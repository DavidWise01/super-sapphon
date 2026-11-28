#!/usr/bin/env python3
"""SAPPHON-236: compare restored journal with separately supplied signed checkpoint.

Signed local fixture checkpoint != authenticated external custody. All outcomes HOLD.
"""
import argparse,base64,hashlib,json,pathlib,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_235_local_highwater as journal

SCHEMA="sapphon-236-detached-highwater-v1"
MAX_INPUT=4*1024*1024
HEX=re.compile(r"^[0-9a-f]{64}$")
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def hex64(x):return type(x) is str and HEX.fullmatch(x) is not None

def check_checkpoint(checkpoint):
    if type(checkpoint) is not dict or set(checkpoint)!={"payload","public_key_pem","signature_base64"}:
        return False,["CHECKPOINT_ENVELOPE_INVALID"]
    p=checkpoint["payload"]
    keys={"schema","custodian_id","checkpoint_sequence","ledger_rows",
          "ledger_highwater_sha256","previous_checkpoint_sha256","retention_reference"}
    if type(p) is not dict or set(p)!=keys or p.get("schema")!=SCHEMA:
        return False,["CHECKPOINT_PAYLOAD_INVALID"]
    faults=[]
    if type(p["custodian_id"]) is not str or not 1<=len(p["custodian_id"])<=128:
        faults.append("CUSTODIAN_ID_INVALID")
    if type(p["retention_reference"]) is not str or not 1<=len(p["retention_reference"])<=160:
        faults.append("RETENTION_REFERENCE_INVALID")
    if type(p["checkpoint_sequence"]) is not int or p["checkpoint_sequence"]<0:
        faults.append("CHECKPOINT_SEQUENCE_INVALID")
    if type(p["ledger_rows"]) is not int or p["ledger_rows"]<0 or p["ledger_rows"]>journal.MAX_ROWS:
        faults.append("LEDGER_LENGTH_INVALID")
    if p["ledger_rows"]==0 and p["ledger_highwater_sha256"] is not None:
        faults.append("EMPTY_LEDGER_HIGHWATER_INVALID")
    if p["ledger_rows"]>0 and not hex64(p["ledger_highwater_sha256"]):
        faults.append("LEDGER_HIGHWATER_INVALID")
    if p["previous_checkpoint_sha256"] is not None and not hex64(p["previous_checkpoint_sha256"]):
        faults.append("CHECKPOINT_PREDECESSOR_INVALID")
    try:
        key=load_pem_public_key(checkpoint["public_key_pem"].encode())
        if not isinstance(key,Ed25519PublicKey):raise ValueError("not ed25519")
        signature=base64.b64decode(checkpoint["signature_base64"],validate=True)
        key.verify(signature,canonical(p))
    except Exception:
        faults.append("CHECKPOINT_SIGNATURE_INVALID")
    return not faults,sorted(set(faults))

def assess(rows,checkpoint,anchor=None,prior_checkpoint=None):
    audit=journal.audit_rows(rows)
    verified,problems=check_checkpoint(checkpoint)
    faults=list(problems)+audit["faults"]
    p=checkpoint.get("payload",{}) if type(checkpoint) is dict else {}
    if type(p) is not dict:p={}
    # Local public-key bytes can be pinned by caller but caller cannot
    # self-certify that the pin was established by an external custodian.
    if anchor is None:
        faults.append("EXTERNALLY_PROVISIONED_ANCHOR_MISSING")
    elif type(anchor) is not dict or set(anchor)!={"public_key_sha256","custodian_id"} or not hex64(anchor.get("public_key_sha256")):
        faults.append("ANCHOR_SCHEMA_INVALID")
    elif type(checkpoint) is dict and (
        hashlib.sha256(checkpoint["public_key_pem"].encode()).hexdigest()!=anchor["public_key_sha256"]
        or p.get("custodian_id")!=anchor["custodian_id"]):
        faults.append("CHECKPOINT_ANCHOR_MISMATCH")
    if prior_checkpoint is not None:
        prior_ok,prior_faults=check_checkpoint(prior_checkpoint)
        if not prior_ok:faults.extend("PRIOR_"+e for e in prior_faults)
        else:
            earlier=prior_checkpoint["payload"]
            if type(p.get("checkpoint_sequence")) is int:
                if p["checkpoint_sequence"]<=earlier["checkpoint_sequence"]:
                    faults.append("CHECKPOINT_COUNTER_REWIND")
                if p["previous_checkpoint_sha256"]!=sha(prior_checkpoint):
                    faults.append("CHECKPOINT_ANCESTRY_MISMATCH")
                if p.get("custodian_id")!=earlier["custodian_id"]:
                    faults.append("CUSTODIAN_CHANGE_UNAUTHENTICATED")
                if type(p.get("ledger_rows")) is int and p["ledger_rows"]<earlier["ledger_rows"]:
                    faults.append("CHECKPOINT_LEDGER_ROLLBACK")
    elif p.get("checkpoint_sequence") not in (0,None) or p.get("previous_checkpoint_sha256") is not None:
        faults.append("CHECKPOINT_PREFIX_UNANCHORED")
    relation="UNDETERMINED"
    if verified and audit["valid"]:
        length=p["ledger_rows"]
        h=p["ledger_highwater_sha256"]
        if length==0:
            relation="EMPTY_CHECKPOINT_PREFIX" if rows else "EMPTY_MATCH"
        elif len(rows)<length:
            relation="LOCAL_WHOLE_LEDGER_ROLLBACK_DETECTED"
            faults.append("LOCAL_LEDGER_BEHIND_DETACHED_HIGHWATER")
        else:
            local_at_checkpoint=rows[length-1]["row_sha256"]
            if local_at_checkpoint!=h:
                relation="DIVERGENT_HISTORY_DETECTED"
                faults.append("LOCAL_LEDGER_FORK_FROM_DETACHED_HIGHWATER")
            elif len(rows)==length:relation="CHECKPOINT_BYTES_MATCH"
            else:relation="LOCAL_EXTENSION_NOT_EXTERNALLY_ANCHORED"
    elif not audit["valid"]:
        relation="INVALID_LOCAL_HISTORY"
    result={"schema":"sapphon-236-checkpoint-comparison-v1",
        "state":"DETACHED_CHECKPOINT_COMPARISON_HOLD",
        "relation":relation,
        "checkpoint_signature_valid":verified,
        "checkpoint_sha256":sha(checkpoint),
        "checkpoint_ledger_rows":p.get("ledger_rows"),
        "local_rows":len(rows) if type(rows) is list else None,
        "local_highwater_sha256":audit["highwater"],
        "checkpoint_retained":checkpoint,
        "prior_checkpoint_retained":prior_checkpoint,
        "blockers":sorted(set(faults+["INDEPENDENT_CUSTODY_UNVERIFIED",
            "OUT_OF_BAND_CHECKPOINT_READBACK_UNVERIFIED",
            "GLOBAL_ANTI_ROLLBACK_UNVERIFIED","AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=sha(result)
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--journal",required=True)
    ap.add_argument("--checkpoint",required=True)
    ap.add_argument("--anchor")
    ap.add_argument("--prior-checkpoint")
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    def read(p):
        if p is None:return None
        path=pathlib.Path(p)
        if path.stat().st_size>MAX_INPUT:raise ValueError("CHECKPOINT_INPUT_TOO_LARGE")
        return json.loads(path.read_text())
    result=assess(journal.read_rows(a.journal),read(a.checkpoint),read(a.anchor),read(a.prior_checkpoint))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["relation"],result["decision"])
if __name__=="__main__":main()
