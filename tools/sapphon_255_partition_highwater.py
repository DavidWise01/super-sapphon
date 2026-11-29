#!/usr/bin/env python3
"""SAPPHON-255: partitioned signed escrow observations and stale highwater audit.

All provided key pins and custodian domains are source-owned claims. Valid
signatures prove correspondence to supplied keys, NOT independent custody.
Complete conflicting fork bytes are always retained. Recovery always HOLD.
"""
import argparse
import hashlib
import json
import pathlib
import sapphon_252_nonce_escrow_rollback as escrow
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-255-partitioned-highwater-audit-v1"
MAX_CUSTODIANS=12
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canon(x)).hexdigest()
def hex64(x):return fork_reader.hex64(x)

def assess(observations,challenge_nonce,manifest,fetcher=fork_reader.remote.fetch_https):
    faults=[];items=[];claims=[];domains={};fingerprints={};seen=set()
    if type(observations) is not list or not 1<=len(observations)<=MAX_CUSTODIANS:
        faults.append("CUSTODIAN_OBSERVATIONS_INVALID");observations=[]
    if not hex64(challenge_nonce):faults.append("CHALLENGE_NONCE_INVALID")
    for idx,obs in enumerate(observations):
        issues=[];result={"index":idx,"source_observation":obs,"state":"UNAVAILABLE"}
        expected={"custodian_id","claimed_ancestry_root","status","receipt","key_pin","advertised_sequence"}
        if type(obs) is not dict or set(obs)!=expected:
            issues.append("OBSERVATION_SCHEMA_INVALID")
        else:
            ident=obs["custodian_id"]
            if type(ident) is not str or not 1<=len(ident)<=128:
                issues.append("CUSTODIAN_ID_INVALID")
            elif ident in seen:
                issues.append("DUPLICATE_CUSTODIAN_ID")
            else:seen.add(ident)
            root=obs["claimed_ancestry_root"]
            if type(root) is not str or not 1<=len(root)<=160:
                issues.append("ANCESTRY_LABEL_INVALID")
            else:domains.setdefault(root,[]).append(ident)
            status=obs["status"]
            if status not in ("AVAILABLE","PARTITIONED","DELAYED"):
                issues.append("CUSTODIAN_STATUS_INVALID")
            if status=="AVAILABLE":
                result["state"]="RECEIPT_SUBMITTED"
                receipt=obs["receipt"]
                issues.extend(escrow.verify_envelope(receipt,obs["key_pin"],challenge_nonce))
                if not issues:
                    body=receipt["payload"]
                    if body["claimed_custodian"]!=ident:
                        issues.append("SIGNED_CUSTODIAN_LABEL_MISMATCH")
                    if type(obs["advertised_sequence"]) is not int or obs["advertised_sequence"]<0:
                        issues.append("ADVERTISED_SEQUENCE_INVALID")
                    elif obs["advertised_sequence"]!=body["row_count"]:
                        issues.append("ADVERTISEMENT_DIFFERS_FROM_SIGNED_ROW_COUNT")
                    fp=escrow.fingerprint(receipt["public_key_pem"])
                    fingerprints.setdefault(fp,[]).append(ident)
                    claims.append({"id":ident,
                        "escrow_epoch":body["claimed_retention_epoch"],
                        "row_count":body["row_count"],
                        "head":body["ledger_head_sha256"],
                        "ledger_digest":body["ledger_sha256"],
                        "fork_digests":body["fork_byte_sha256"],
                        "receipt_sha256":sha(receipt),
                        "source_root":root,
                        "signature_valid":True})
            elif status in ("PARTITIONED","DELAYED"):
                if obs["receipt"] is not None:
                    issues.append("NONAVAILABLE_CUSTODIAN_RECEIPT_UNEXPECTED")
                if obs["advertised_sequence"] is not None:
                    issues.append("NONAVAILABLE_CUSTODIAN_SEQUENCE_UNTRUSTED")
                result["state"]=status
                issues.append("CUSTODIAN_"+status)
        result["faults"]=sorted(set(issues));faults.extend(issues);items.append(result)
    fork_observation=fork_reader.assess(manifest,fetcher)
    heads={r["id"]:r["bytes_sha256"] for r in fork_observation["observations"]
           if r.get("branch") is not None}
    if len(heads)!=2 or len(fork_observation["forks_retained"])!=1:
        faults.append("TWO_COMPLETE_COMPETING_FORKS_REQUIRED")
    for c in claims:
        if c["fork_digests"]!=heads:faults.append("SIGNED_FORK_BYTES_MISMATCH")
    if not claims:faults.append("NO_SIGNED_ESCROW_AVAILABLE")
    top_seq=max((c["row_count"] for c in claims),default=None)
    top_epoch=max((c["escrow_epoch"] for c in claims),default=None)
    for c in claims:
        if c["row_count"]<top_seq:faults.append("SIGNED_HIGHWATER_STALE")
        if c["escrow_epoch"]<top_epoch:faults.append("SIGNED_ESCROW_EPOCH_STALE")
    for i,left in enumerate(claims):
        for right in claims[i+1:]:
            if (left["escrow_epoch"],left["row_count"])==(right["escrow_epoch"],right["row_count"]):
                if (left["head"],left["ledger_digest"])!=(right["head"],right["ledger_digest"]):
                    faults.append("CONTRADICTORY_SIGNED_HIGHWATER")
            if left["receipt_sha256"]==right["receipt_sha256"]:
                faults.append("IDENTICAL_RECEIPT_MULTIPLE_CLAIMED_CUSTODIANS")
    if any(len(v)>1 for v in fingerprints.values()):
        faults.append("ONE_SIGNER_MULTIPLE_CLAIMED_CUSTODIANS")
    if any(len(v)>1 for v in domains.values()):
        faults.append("ONE_ANCESTRY_MULTIPLE_CLAIMED_CUSTODIANS")
    out={"schema":SCHEMA,"state":"CUSTODY_PARTITION_HIGHWATER_HOLD",
         "observations_retained":items,"valid_source_owned_signed_claims":claims,
         "source_signer_groups":fingerprints,"declared_ancestry_groups":domains,
         "complete_remote_fork_readback":fork_observation,
         "highest_advertised_signed_sequence":top_seq,
         "highest_claimed_retention_epoch":top_epoch,
         "faults":sorted(set(faults)),
         "blockers":sorted(set(faults+[
             "INDEPENDENT_OPERATOR_AND_TRUST_ROOT_UNVERIFIED",
             "REAL_CUSTODIAN_PARTITION_NOT_OBSERVED",
             "AUTHENTICATED_EXTERNAL_HIGHWATER_UNVERIFIED",
             "LIVE_REMOTE_CHALLENGE_ORIGIN_UNVERIFIED",
             "AUTHENTICATED_UTC_UNVERIFIED"])),
         "independently_authenticated_witnesses":0,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=sha(out)
    return out

def main():
    parser=argparse.ArgumentParser()
    for name in ("observations","nonce","manifest","out"):
        parser.add_argument("--"+name,required=True)
    args=parser.parse_args()
    def load(path):
        p=pathlib.Path(path)
        if p.stat().st_size>MAX_INPUT:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(p.read_text())
    report=assess(load(args.observations),args.nonce,load(args.manifest))
    dst=pathlib.Path(args.out);dst.parent.mkdir(parents=True,exist_ok=True)
    dst.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(report["state"],len(report["valid_source_owned_signed_claims"]),report["decision"])
if __name__=="__main__":main()
