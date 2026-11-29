#!/usr/bin/env python3
"""SAPPHON-248: independent-escrow *interface* and whole-state rollback denial.

A remote independent custodian is NOT configured or authenticated by this code.
The engine tests externally supplied escrow observations against a restored
whole-state snapshot. It never promotes source-owned evidence to custody.
"""
import argparse,hashlib,json,pathlib
import sapphon_247_signed_escrow_parity as escrow
import sapphon_241_full_fork_readback as forks

SCHEMA="sapphon-248-whole-state-rollback-v1"
MAX_FILE=4*1024*1024
def canon(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(value):return hashlib.sha256(canon(value)).hexdigest()
def sha256(x):return forks.hex64(x)

def assess(manifest,local_snapshot,remote_receipt,remote_key_pin,nonce,
           prior_remote_receipt=None,fetcher=forks.remote.fetch_https):
    faults=[]
    if type(local_snapshot) is not dict or set(local_snapshot)!={"local_state","local_escrow_receipt"}:
        faults.append("SNAPSHOT_SCHEMA_INVALID")
        local_snapshot={"local_state":{},"local_escrow_receipt":None}
    local_state=local_snapshot["local_state"]
    local_receipt=local_snapshot["local_escrow_receipt"]
    if type(local_receipt) is not dict:
        faults.append("LOCAL_ESCROW_RECEIPT_ABSENT")
    else:
        valid,reason=escrow.verify_receipt(local_receipt)
        if not valid:faults.extend("LOCAL_"+v for v in reason)
    observed=escrow.assess(manifest,remote_receipt,remote_key_pin,nonce,
                            local_state,prior_remote_receipt,fetcher)
    faults.extend(observed["parity_faults"])
    remote_valid=observed["escrow_signature_valid"]
    local_valid=(type(local_receipt) is dict and
                 escrow.verify_receipt(local_receipt)[0])
    if local_valid and remote_valid:
        old=local_receipt["payload"]
        new=remote_receipt["payload"]
        if old["custodian_id"]!=new["custodian_id"]:
            faults.append("ESCROW_CUSTODIAN_ANCESTRY_CHANGED")
        if old["escrow_sequence"]>new["escrow_sequence"]:
            faults.append("REMOTE_ESCROW_STALE_RELATIVE_TO_LOCAL")
        if old["escrow_sequence"]<new["escrow_sequence"]:
            faults.append("WHOLE_STATE_ROLLBACK_DETECTED_FROM_REMOTE_ESCROW")
        if old["escrow_sequence"]==new["escrow_sequence"] and sha(local_receipt)!=sha(remote_receipt):
            faults.append("SAME_SEQUENCE_ESCROW_FORK_PRESERVED")
        if local_receipt["public_key_pem"]!=remote_receipt["public_key_pem"]:
            faults.append("ESCROW_TRUST_KEY_CHANGED")
        if old["escrow_sequence"]==new["escrow_sequence"] and sha(local_receipt)==sha(remote_receipt):
            # Merely identical receipts prove no independent acquisition.
            faults.append("REMOTE_RECEIPT_REPLICA_NOT_INDEPENDENCE")
        if new["escrow_sequence"]==old["escrow_sequence"]+1:
            if new["previous_escrow_sha256"]!=sha(local_receipt):
                faults.append("RESTORED_SNAPSHOT_ESCROW_LINK_BROKEN")
        if new["escrow_sequence"]>old["escrow_sequence"]+1:
            faults.append("MISSING_ESCROW_INTERMEDIATE_HISTORY")
    retained=[{"role":"local_snapshot","complete_snapshot":local_snapshot,
               "sha256":sha(local_snapshot)},
              {"role":"readback_receipt","complete_receipt":remote_receipt,
               "sha256":sha(remote_receipt)}]
    if prior_remote_receipt is not None:
        retained.append({"role":"prior_remote_receipt","complete_receipt":prior_remote_receipt,
                         "sha256":sha(prior_remote_receipt)})
    out={"schema":SCHEMA,"state":"WHOLE_STATE_ROLLBACK_READBACK_DENIAL_HOLD",
        "remote_signature_valid":remote_valid,
        "full_fork_readback":observed["remote_fork_observation"],
        "escrow_qualification_retained":observed,
        "evidence_retained":retained,
        "whole_snapshot_rollback_observed":"WHOLE_STATE_ROLLBACK_DETECTED_FROM_REMOTE_ESCROW" in faults,
        "faults":sorted(set(faults)),
        "blockers":sorted(set(faults+[
          "INDEPENDENT_ESCROW_OPERATOR_NOT_AUTHENTICATED",
          "REMOTE_ESCROW_TRANSPORT_NOT_PROVEN",
          "OUT_OF_BAND_KEY_PIN_NOT_AUTHENTICATED",
          "REMOTE_ESCROW_DURABILITY_NOT_VERIFIED",
          "COMPLETE_ORIGINAL_SIGNED_FORK_CUSTODY_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "global_rollback_protection_proven":False,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=sha(out)
    return out

def main():
    parser=argparse.ArgumentParser()
    for name in ("manifest","snapshot","remote-receipt","key-pin","nonce","out"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--prior-remote-receipt")
    args=parser.parse_args()
    def load(path):
        p=pathlib.Path(path)
        if p.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(p.read_text())
    result=assess(load(args.manifest),load(args.snapshot),load(args.remote_receipt),
            args.key_pin,args.nonce,load(args.prior_remote_receipt)
            if args.prior_remote_receipt else None)
    output=pathlib.Path(args.out);output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(result["state"],result["whole_snapshot_rollback_observed"],result["decision"])
if __name__=="__main__":main()
