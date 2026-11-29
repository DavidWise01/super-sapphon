#!/usr/bin/env python3
"""SAPPHON-249: remote escrow acquisition, three-ancestry audit and rollback HOLD.

Three URLs, labels, or signatures do not establish three independent custodians.
This verifier reads actual HTTPS source-owned fixtures and compares a newer
receipt against a restored local snapshot. Recovery is categorically denied.
"""
import argparse,hashlib,json,pathlib
import sapphon_233_remote_acquisition as network
import sapphon_247_signed_escrow_parity as signed
import sapphon_248_whole_state_escrow as snapshot_gate

MAX_TARGETS=12
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canon(x)).hexdigest()
def hex64(s):return signed.hex64(s)

def assess(targets,snapshot,history_manifest,fetcher=network.fetch_https):
    faults=[];readbacks=[];owned_groups={};identity_groups={}
    if type(targets) is not list or not 2<=len(targets)<=MAX_TARGETS:
        faults.append("TARGET_INVENTORY_INVALID");targets=[]
    if type(snapshot) is not dict or set(snapshot)!={"local_state","local_escrow_receipt"}:
        faults.append("LOCAL_SNAPSHOT_INVALID")
        snapshot={"local_state":{},"local_escrow_receipt":None}
    seen_ids=set();seen_receipts={};seen_urls=set();verified=[]
    for index,target in enumerate(targets):
        issues=[]
        record={"index":index,"state":"NOT_OBSERVED","receipt":None,
                "raw_sha256":None,"byte_count":None,"faults":[]}
        keys={"id","url","expected_byte_sha256","claimed_custodian",
              "declared_ancestry_root","signer_key_sha256","claimed_restart_epoch"}
        if type(target) is not dict or set(target)!=keys:
            issues.append("TARGET_SCHEMA_INVALID")
        else:
            record.update({k:target[k] for k in ("id","url","claimed_custodian",
                "declared_ancestry_root","claimed_restart_epoch")})
            for k in ("id","claimed_custodian","declared_ancestry_root"):
                if type(target[k]) is not str or not 1<=len(target[k])<=160:
                    issues.append("TARGET_IDENTITY_INVALID")
            if target["id"] in seen_ids:issues.append("DUPLICATE_TARGET_ID")
            seen_ids.add(target["id"])
            for k in ("expected_byte_sha256","signer_key_sha256"):
                if not hex64(target[k]):issues.append("TARGET_DIGEST_INVALID")
            if type(target["claimed_restart_epoch"]) is not int or target["claimed_restart_epoch"]<0:
                issues.append("RESTART_EPOCH_INVALID")
            ok,reason=network.public_url(target["url"])
            if not ok:issues.append(reason)
            if target["url"] in seen_urls:issues.append("DUPLICATE_URL_NOT_INDEPENDENT")
            seen_urls.add(target["url"])
            if not issues:
                try:
                    remote=fetcher(target["url"])
                    data=remote["bytes"]
                    if remote.get("status")!=200 or type(data) is not bytes or len(data)>network.MAX_BYTES:
                        raise ValueError("REMOTE_BYTES_INVALID")
                    record["state"]="HTTPS_BYTES_OBSERVED"
                    record["byte_count"]=len(data)
                    record["raw_sha256"]=hashlib.sha256(data).hexdigest()
                    if record["raw_sha256"]!=target["expected_byte_sha256"]:
                        issues.append("ESCROW_BYTE_PIN_MISMATCH")
                    try:receipt=json.loads(data)
                    except (ValueError,UnicodeDecodeError):
                        receipt=None;issues.append("ESCROW_JSON_INVALID")
                    if receipt is not None:
                        record["receipt"]=receipt
                        good,reasons=signed.verify_receipt(receipt)
                        issues.extend(reasons)
                        record["signature_valid"]=good
                        if good:
                            fp=hashlib.sha256(receipt["public_key_pem"].encode()).hexdigest()
                            if fp!=target["signer_key_sha256"]:
                                issues.append("ESCROW_KEY_PIN_MISMATCH")
                            p=receipt["payload"]
                            record["escrow_sequence"]=p["escrow_sequence"]
                            if p["escrow_sequence"]!=target["claimed_restart_epoch"]:
                                issues.append("DECLARED_RESTART_SEQUENCE_MISMATCH")
                            receipt_hash=sha(receipt)
                            record["receipt_sha256"]=receipt_hash
                            if receipt_hash in seen_receipts:
                                issues.append("DUPLICATE_RECEIPT_ACROSS_ENDPOINTS")
                                record["same_bytes_as"]=seen_receipts[receipt_hash]
                            else:seen_receipts[receipt_hash]=target["id"]
                            identity_groups.setdefault(fp,[]).append(target["id"])
                            owned_groups.setdefault(target["declared_ancestry_root"],[]).append(target["id"])
                            verified.append((p["escrow_sequence"],receipt,target,record))
                except (OSError,ValueError,KeyError,TypeError) as error:
                    issues.append("ESCROW_FETCH_FAILED_"+type(error).__name__)
        record["faults"]=sorted(set(issues));faults.extend(issues);readbacks.append(record)
    newest=max(verified,key=lambda x:x[0]) if verified else None
    older=min(verified,key=lambda x:x[0]) if len(verified)>1 else None
    local_snapshot= snapshot["local_escrow_receipt"]
    local_seq=None
    if type(local_snapshot) is dict and signed.verify_receipt(local_snapshot)[0]:
        local_seq=local_snapshot["payload"]["escrow_sequence"]
    if newest:
        top_seq,top_receipt,top_target,_=newest
        if any(seq<top_seq for seq,_,_,_ in verified):
            faults.append("STALE_ESCROW_REPLAY_DETECTED")
        if local_seq is not None and top_seq>local_seq:
            faults.append("WHOLE_SNAPSHOT_BEHIND_REMOTE_ESCROW")
        if local_seq is not None and top_seq<local_seq:
            faults.append("REMOTE_ESCROW_BEHIND_LOCAL")
        if older and top_seq>older[0]:
            if top_receipt["payload"]["previous_escrow_sha256"]!=sha(older[1]):
                faults.append("REMOTE_ESCROW_ANCESTRY_BROKEN")
        elif top_seq>0:
            faults.append("REMOTE_ESCROW_PREDECESSOR_UNAVAILABLE")
    else:faults.append("NO_VERIFIABLE_REMOTE_ESCROW")
    if len(identity_groups)<3:faults.append("THREE_DISTINCT_SIGNING_KEYS_NOT_OBSERVED")
    if len(owned_groups)<3:faults.append("THREE_DECLARED_ANCESTRIES_NOT_PRESENT")
    # This secondary full-body assessment compares a restored snapshot to the
    # freshest available escrow, with both complete fork bodies from HTTPS.
    # It remains a source-owned observation; no external trust promotion.
    comparison=None
    if newest:
        comparison=snapshot_gate.assess(history_manifest,snapshot,newest[1],
           newest[2]["signer_key_sha256"],newest[1]["payload"]["challenge_nonce"],
           older[1] if older and older[0]<newest[0] else None,fetcher)
        if comparison["full_fork_readback"]["complete_branches_verified"]!=2:
            faults.append("COMPLETE_FORK_BYTE_PARITY_UNVERIFIED")
        if len(comparison["full_fork_readback"]["forks_retained"])!=1:
            faults.append("COMPETING_FORK_PAIR_MISSING")
    output={"schema":"sapphon-249-escrow-provenance-audit-v1",
        "state":"REMOTE_ESCROW_THREE_ANCESTRY_AUDIT_HOLD",
        "escrow_acquisitions":readbacks,"verified_receipts":len(verified),
        "signer_fingerprint_groups":identity_groups,
        "declared_ancestry_groups":owned_groups,
        "independent_ancestry_confirmed":False,
        "newest_escrow_sequence":newest[0] if newest else None,
        "local_escrow_sequence":local_seq,
        "whole_state_comparison":comparison,
        "faults":sorted(set(faults)),
        "blockers":sorted(set(faults+[
            "SOURCE_OWNED_ESCROW_NOT_INDEPENDENT_CUSTODY",
            "EXTERNAL_TRUST_ANCHOR_PROVISIONING_UNVERIFIED",
            "FRESH_REMOTE_CHALLENGE_UNVERIFIED",
            "PHYSICAL_RESTART_AND_DURABLE_ESCROW_UNVERIFIED",
            "THREE_AUTHENTICATED_INDEPENDENT_WITNESSES_MISSING",
            "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "global_anti_rollback_authenticated":False,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    output["evidence_sha256"]=sha(output)
    return output

def main():
    parser=argparse.ArgumentParser()
    for name in ("targets","snapshot","fork-manifest","out"):parser.add_argument("--"+name,required=True)
    a=parser.parse_args()
    def read(path):
        file=pathlib.Path(path)
        if file.stat().st_size>MAX_INPUT:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(file.read_text())
    out=assess(read(a.targets),read(a.snapshot),read(a.fork_manifest))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    print(out["state"],out["verified_receipts"],out["independently_authenticated_witnesses"])
if __name__=="__main__":main()
