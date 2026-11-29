#!/usr/bin/env python3
"""SAPPHON-252: signed highwater readback, whole-ledger rollback and fork HOLD.

The escrow object is *supplied* by the caller, not independently retrieved.
A source-owned signature and pin cannot establish independent remote custody.
"""
import argparse
import base64
import hashlib
import json
import pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_251_nonce_persistence as ledger_gate
import sapphon_241_full_fork_readback as fork_gate

SCHEMA="sapphon-252-signed-nonce-escrow-v1"
MAX_INPUT=4*1024*1024
def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def fingerprint(pem):return hashlib.sha256(pem.encode()).hexdigest()

def verify_envelope(envelope,key_pin,nonce):
    errors=[]
    if type(envelope) is not dict or set(envelope)!={"payload","public_key_pem","signature_base64"}:
        return ["ESCROW_ENVELOPE_INVALID"]
    body=envelope["payload"]
    expected={"schema","challenge_nonce","ledger_sha256","row_count","ledger_head_sha256",
              "highwaters","fork_byte_sha256","claimed_custodian","claimed_retention_epoch"}
    if type(body) is not dict or set(body)!=expected or body.get("schema")!=SCHEMA:
        return ["ESCROW_BODY_INVALID"]
    if type(envelope["public_key_pem"]) is not str or fingerprint(envelope["public_key_pem"])!=key_pin:
        errors.append("ESCROW_SIGNER_PIN_MISMATCH")
    if body["challenge_nonce"]!=nonce or not ledger_gate.prior.hex64(nonce):
        errors.append("ESCROW_NONCE_NOT_BOUND")
    if type(body["row_count"]) is not int or body["row_count"]<0:
        errors.append("ESCROW_ROW_COUNT_INVALID")
    if type(body["claimed_retention_epoch"]) is not int or body["claimed_retention_epoch"]<0:
        errors.append("ESCROW_EPOCH_INVALID")
    if type(body["claimed_custodian"]) is not str or not body["claimed_custodian"]:
        errors.append("ESCROW_CUSTODIAN_INVALID")
    if not ledger_gate.prior.hex64(body["ledger_sha256"]):
        errors.append("ESCROW_LEDGER_HASH_INVALID")
    if body["ledger_head_sha256"] is not None and not ledger_gate.prior.hex64(body["ledger_head_sha256"]):
        errors.append("ESCROW_HEAD_INVALID")
    if type(body["highwaters"]) is not dict or type(body["fork_byte_sha256"]) is not dict or len(body["fork_byte_sha256"])!=2:
        errors.append("ESCROW_MAP_INVALID")
    try:
        key=load_pem_public_key(envelope["public_key_pem"].encode())
        if not isinstance(key,Ed25519PublicKey):raise ValueError("NOT_ED25519")
        key.verify(base64.b64decode(envelope["signature_base64"],validate=True),canonical(body))
    except Exception:
        errors.append("ESCROW_SIGNATURE_INVALID")
    return sorted(set(errors))

def assess(local_ledger,retained_ledger,envelope,key_pin,nonce,fork_manifest,
           fetcher=fork_gate.remote.fetch_https):
    problems=[]
    local_errors,_=ledger_gate.verify_ledger(local_ledger)
    retained_errors,_=ledger_gate.verify_ledger(retained_ledger)
    problems.extend("LOCAL_"+x for x in local_errors)
    problems.extend("RETAINED_"+x for x in retained_errors)
    escrow_errors=verify_envelope(envelope,key_pin,nonce)
    problems.extend(escrow_errors)
    fork_observation=fork_gate.assess(fork_manifest,fetcher)
    fork_heads={r["id"]:r["bytes_sha256"] for r in fork_observation["observations"]
                if r.get("branch") is not None}
    if len(fork_heads)!=2 or len(fork_observation["forks_retained"])!=1:
        problems.append("COMPLETE_COMPETING_FORKS_NOT_OBSERVED")
    if not retained_errors and not local_errors:
        old=local_ledger["rows"];new=retained_ledger["rows"]
        if len(old)>len(new):
            problems.append("LOCAL_LEDGER_AHEAD_OF_RETAINED")
        elif old!=new[:len(old)]:
            problems.append("LEDGER_ANCESTRY_DIVERGED")
        elif len(old)<len(new):
            problems.append("WHOLE_LOCAL_LEDGER_ROLLBACK_EXPOSED")
        if len(old)==len(new) and old==new:
            problems.append("RETAINED_LEDGER_IS_IDENTICAL_REPLICA")
        for ident,head in local_ledger["highwaters"].items():
            if ident not in retained_ledger["highwaters"]:
                problems.append("RETAINED_CUSTODIAN_HISTORY_MISSING")
            elif retained_ledger["highwaters"][ident]<head:
                problems.append("RETAINED_HIGHWATER_BACKWARD")
    if not escrow_errors:
        body=envelope["payload"]
        if body["ledger_sha256"]!=digest(retained_ledger):
            problems.append("ESCROW_LEDGER_BODY_SUBSTITUTED")
        if body["row_count"]!=len(retained_ledger["rows"]):
            problems.append("ESCROW_ROW_COUNT_MISMATCH")
        if body["ledger_head_sha256"]!=retained_ledger["head_sha256"]:
            problems.append("ESCROW_HEAD_BINDING_INVALID")
        if body["highwaters"]!=retained_ledger["highwaters"]:
            problems.append("ESCROW_HIGHWATERS_MISMATCH")
        if body["fork_byte_sha256"]!=fork_heads:
            problems.append("ESCROW_FORK_BYTES_MISMATCH")
    result={"schema":"sapphon-252-highwater-rollback-audit-v1",
      "state":"SOURCE_OWNED_NONCE_ESCROW_ROLLBACK_HOLD",
      "local_ledger_retained":local_ledger,
      "retained_ledger_retained":retained_ledger,
      "signed_escrow_envelope_retained":envelope,
      "fork_observation":fork_observation,
      "whole_ledger_rollback_observed":"WHOLE_LOCAL_LEDGER_ROLLBACK_EXPOSED" in problems,
      "signature_valid":not escrow_errors,
      "faults":sorted(set(problems)),
      "blockers":sorted(set(problems+[
        "ESCROW_RETENTION_OUTSIDE_OWNER_CONTROL_UNVERIFIED",
        "SIGNER_ENROLLMENT_INDEPENDENCE_UNVERIFIED",
        "FRESH_REMOTE_CHALLENGE_TRANSPORT_NOT_EXECUTED",
        "RETAINED_LEDGER_ROLLBACK_WITH_ESCROW_NOT_EXCLUDED",
        "FULL_ORIGINAL_SIGNED_FORKS_EXTERNAL_CUSTODY_UNVERIFIED",
        "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    ap=argparse.ArgumentParser()
    for k in ("local-ledger","retained-ledger","envelope","key-pin","nonce","fork-manifest","out"):
        ap.add_argument("--"+k,required=True)
    a=ap.parse_args()
    def load(p):
        f=pathlib.Path(p)
        if f.stat().st_size>MAX_INPUT:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    r=assess(load(a.local_ledger),load(a.retained_ledger),load(a.envelope),
             a.key_pin,a.nonce,load(a.fork_manifest))
    path=pathlib.Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],r["whole_ledger_rollback_observed"],r["decision"])
if __name__=="__main__":main()
