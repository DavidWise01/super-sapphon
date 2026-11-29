#!/usr/bin/env python3
"""SAPPHON-250 — fresh signed escrow challenge and signer ancestry audit.

Inputs may be signed but remain *untrusted source-owned assertions* unless
enrollment provenance was independently authenticated out of band.
No recovery path or witness promotion is implemented.
"""
import argparse
import base64
import hashlib
import json
import pathlib
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

SCHEMA="sapphon-250-fresh-escrow-challenge-v1"
REPORT="sapphon-250-key-ancestry-qualification-v1"
HEXDIGEST=re.compile(r"^[0-9a-f]{64}$")
MAX_ITEMS=12
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()
def hex64(value):
    return type(value) is str and HEXDIGEST.fullmatch(value) is not None
def fingerprint(pem):
    return hashlib.sha256(pem.encode()).hexdigest()
def verify(pem,signature,payload):
    try:
        public=load_pem_public_key(pem.encode())
        if not isinstance(public,Ed25519PublicKey):return False
        public.verify(base64.b64decode(signature,validate=True),canonical(payload))
        return True
    except Exception:
        return False

def assess(challenges,responses,key_inventory,prior_highwater=None):
    issues=[]
    if type(challenges) is not list or not 1<=len(challenges)<=MAX_ITEMS:
        issues.append("CHALLENGE_INVENTORY_INVALID");challenges=[]
    if type(responses) is not list or len(responses)>MAX_ITEMS:
        issues.append("RESPONSE_INVENTORY_INVALID");responses=[]
    if type(key_inventory) is not dict:
        issues.append("KEY_INVENTORY_INVALID");key_inventory={}
    if prior_highwater is None:prior_highwater={}
    if type(prior_highwater) is not dict:
        issues.append("PRIOR_HIGHWATER_INVALID");prior_highwater={}
    requests={};nonce_seen=set()
    for ch in challenges:
        if type(ch) is not dict or set(ch)!={"custodian_id","nonce","escrow_receipt_sha256","minimum_sequence"}:
            issues.append("CHALLENGE_SCHEMA_INVALID");continue
        ident=ch["custodian_id"]
        if type(ident) is not str or not 1<=len(ident)<=128 or not hex64(ch["nonce"]) or not hex64(ch["escrow_receipt_sha256"]) or type(ch["minimum_sequence"]) is not int or ch["minimum_sequence"]<0:
            issues.append("CHALLENGE_FIELDS_INVALID");continue
        if ident in requests:issues.append("CHALLENGE_CUSTODIAN_DUPLICATE")
        if ch["nonce"] in nonce_seen:issues.append("CHALLENGE_NONCE_REPLAY")
        requests[ident]=ch
        nonce_seen.add(ch["nonce"])
    observations=[];by_signer={};by_root={};response_ids=set()
    for index,reply in enumerate(responses):
        faults=[];record={"index":index,"complete_response":reply,"signature_valid":False}
        expected={"payload","signature_base64"}
        if type(reply) is not dict or set(reply)!=expected:
            faults.append("RESPONSE_ENVELOPE_INVALID")
        else:
            p=reply["payload"]
            fields={"schema","custodian_id","nonce","escrow_receipt_sha256",
                    "checkpoint_sequence","fork_a_sha256","fork_b_sha256",
                    "challenge_session_id"}
            if type(p) is not dict or set(p)!=fields or p.get("schema")!=SCHEMA:
                faults.append("RESPONSE_PAYLOAD_INVALID")
            else:
                ident=p["custodian_id"]
                record["custodian_id"]=ident
                if type(ident) is not str or not 1<=len(ident)<=128:
                    faults.append("RESPONSE_CUSTODIAN_INVALID")
                if ident in response_ids:faults.append("DUPLICATE_CUSTODIAN_RESPONSE")
                response_ids.add(ident)
                if any(not hex64(p[k]) for k in ("nonce","escrow_receipt_sha256",
                         "fork_a_sha256","fork_b_sha256")):
                    faults.append("RESPONSE_DIGEST_INVALID")
                if type(p["checkpoint_sequence"]) is not int or p["checkpoint_sequence"]<0:
                    faults.append("SEQUENCE_INVALID")
                if type(p["challenge_session_id"]) is not str or not 1<=len(p["challenge_session_id"])<=128:
                    faults.append("SESSION_ID_INVALID")
                request=requests.get(ident)
                if request is None:
                    faults.append("UNSOLICITED_RESPONSE")
                else:
                    if p["nonce"]!=request["nonce"]:
                        faults.append("CHALLENGE_BINDING_INVALID")
                    if p["escrow_receipt_sha256"]!=request["escrow_receipt_sha256"]:
                        faults.append("ESCROW_RECEIPT_SUBSTITUTED")
                    if type(p["checkpoint_sequence"]) is int and p["checkpoint_sequence"]<request["minimum_sequence"]:
                        faults.append("SEQUENCE_BELOW_CHALLENGE_FLOOR")
                old=prior_highwater.get(ident)
                if old is not None and (type(old) is not int or
                        type(p["checkpoint_sequence"]) is not int or
                        p["checkpoint_sequence"]<old):
                    faults.append("HIGHWATER_ROLLBACK")
                item=key_inventory.get(ident)
                if type(item) is not dict or set(item)!={"public_key_pem","key_sha256","ancestry_root","enrollment_reference"}:
                    faults.append("KEY_ENROLLMENT_MISSING")
                else:
                    pem=item["public_key_pem"]
                    if type(pem) is not str or not 1<=len(pem)<=4096:
                        faults.append("ENROLLED_PUBLIC_KEY_INVALID")
                    else:
                        fp=fingerprint(pem)
                        if fp!=item["key_sha256"]:
                            faults.append("ENROLLED_KEY_PIN_MISMATCH")
                        record["signature_valid"]=verify(pem,reply["signature_base64"],p)
                        if not record["signature_valid"]:
                            faults.append("CHALLENGE_RESPONSE_SIGNATURE_INVALID")
                        by_signer.setdefault(fp,[]).append(ident)
                    root=item["ancestry_root"]
                    if type(root) is not str or not 1<=len(root)<=160:
                        faults.append("ANCESTRY_ROOT_INVALID")
                    else:
                        by_root.setdefault(root,[]).append(ident)
                    if type(item["enrollment_reference"]) is not str or not item["enrollment_reference"]:
                        faults.append("ENROLLMENT_REFERENCE_INVALID")
        record["faults"]=sorted(set(faults));issues.extend(faults);observations.append(record)
    if set(requests)!=response_ids:issues.append("CHALLENGE_RESPONSE_INVENTORY_INCOMPLETE")
    if any(len(v)>1 for v in by_signer.values()):
        issues.append("ONE_SIGNER_MULTIPLE_CUSTODIAN_LABELS")
    if any(len(v)>1 for v in by_root.values()):
        issues.append("ONE_ANCESTRY_MULTIPLE_CUSTODIAN_LABELS")
    report={"schema":REPORT,"state":"FRESH_CHALLENGE_SOURCE_OWNED_QUALIFICATION_HOLD",
      "challenges_retained":challenges,"responses_retained":observations,
      "signer_groups":by_signer,"declared_ancestry_groups":by_root,
      "locally_valid_signatures":sum(x["signature_valid"] for x in observations),
      "protocol_faults":sorted(set(issues)),
      "blockers":sorted(set(issues+[
          "VERIFIER_NONCE_EXTERNAL_FRESHNESS_UNVERIFIED",
          "TRUST_ANCHORS_NOT_INDEPENDENTLY_PROVISIONED",
          "ACTUAL_REMOTE_CHALLENGE_TRANSPORT_UNVERIFIED",
          "DURABLE_EXTERNAL_HIGHWATER_UNVERIFIED",
          "CUSTODIAN_INDEPENDENT_OPERATION_UNVERIFIED",
          "COMPLETE_FORK_BYTES_POST_RESTART_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=sha(report)
    return report

def main():
    p=argparse.ArgumentParser()
    for label in ("challenges","responses","keys","out"):p.add_argument("--"+label,required=True)
    p.add_argument("--prior")
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>4*1024*1024:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    r=assess(read(a.challenges),read(a.responses),read(a.keys),read(a.prior) if a.prior else None)
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],r["locally_valid_signatures"],r["decision"])
if __name__=="__main__":main()
