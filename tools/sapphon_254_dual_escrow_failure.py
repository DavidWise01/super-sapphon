#!/usr/bin/env python3
"""SAPPHON-254 — double-rollback, conflicting escrow and fork-loss audit.

Source-owned synthetic highwater receipts are not independently durable.
A newer available receipt can expose rollback; this cannot prove that a
common administrator could not roll back BOTH receipts and local history.
All competing branches must be retained. Recovery always HOLD.
"""
import argparse
import hashlib
import json
import pathlib
import sapphon_253_total_snapshot_audit as base
import sapphon_252_nonce_escrow_rollback as escrow
import sapphon_241_full_fork_readback as forks

MAX_FILE=4*1024*1024
SCHEMA="sapphon-254-dual-escrow-rollback-v1"
def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canon(x)).hexdigest()

def assess(restored_snapshot,retained_ledger,external_receipts,
           key_pin,challenge_nonce,fork_manifest,fetcher=forks.remote.fetch_https):
    errors=[]
    if type(external_receipts) is not list or not 1<=len(external_receipts)<=8:
        errors.append("EXTERNAL_RECEIPT_INVENTORY_INVALID");external_receipts=[]
    valid=[]
    for index,receipt in enumerate(external_receipts):
        problems=escrow.verify_envelope(receipt,key_pin,challenge_nonce)
        if problems:
            errors.extend("REMOTE_"+p for p in problems)
        else:
            valid.append((receipt["payload"]["claimed_retention_epoch"],index,receipt))
    receipts_by_epoch={}
    for epoch,index,receipt in valid:
        receipts_by_epoch.setdefault(epoch,[]).append((index,receipt))
    for epoch,matches in receipts_by_epoch.items():
        if len({sha(r) for _,r in matches})>1:
            errors.append("CONTRADICTORY_SIGNED_ESCROW_SAME_EPOCH")
        elif len(matches)>1:
            errors.append("DUPLICATE_ESCROW_COPY_NOT_WITNESS")
    if len({r["public_key_pem"] for _,_,r in valid})>1:
        errors.append("MULTIPLE_SIGNERS_UNTRUSTED_OR_ROTATED")
    newest=max(valid,key=lambda x:x[0]) if valid else None
    local_escrow=(restored_snapshot.get("escrow_receipt")
                  if type(restored_snapshot) is dict else None)
    local_epoch=None
    if type(local_escrow) is dict and type(local_escrow.get("payload")) is dict:
        epoch=local_escrow["payload"].get("claimed_retention_epoch")
        if type(epoch) is int:local_epoch=epoch
    if newest is not None and local_epoch is not None and newest[0]>local_epoch:
        errors.append("BOTH_LOCAL_LEDGER_AND_ESCROW_ROLLED_BACK")
    if newest is None:errors.append("NO_VALID_OUTSIDE_ESCROW_OBSERVATION")
    # No external receipts: still acquire/preserve both histories and mark
    # unverifiable; never silently turn a failed fetch into a positive vote.
    check=None
    if newest is not None:
        check=base.assess(restored_snapshot,retained_ledger,newest[2],
                          key_pin,challenge_nonce,fork_manifest,fetcher)
        errors.extend(check["faults"])
        if not check["whole_snapshot_rollback_exposed"]:
            errors.append("TOTAL_RESTORE_NOT_EXPOSED_BY_SUPPLIED_EVIDENCE")
        readback=check["predecessor_qualification"]["fork_observation"]
    else:
        readback=forks.assess(fork_manifest,fetcher)
    if readback["complete_branches_verified"]!=2 or len(readback["forks_retained"])!=1:
        errors.append("BOTH_COMPLETE_CONFLICTING_FORKS_REQUIRED")
    for item in readback["observations"]:
        errors.extend(item.get("faults",[]))
    result={"schema":SCHEMA,
        "state":"DUAL_ESCROW_ROLLBACK_INJECTION_RECOVERY_HOLD",
        "restored_snapshot_retained":restored_snapshot,
        "retained_highwater_ledger":retained_ledger,
        "all_supplied_escrow_receipts":external_receipts,
        "remote_receipt_count":len(valid),
        "highest_claimed_escrow_epoch":newest[0] if newest else None,
        "local_restored_escrow_epoch":local_epoch,
        "double_rollback_exposed":"BOTH_LOCAL_LEDGER_AND_ESCROW_ROLLED_BACK" in errors,
        "full_fork_observation":readback,
        "total_snapshot_qualification":check,
        "faults":sorted(set(errors)),
        "blockers":sorted(set(errors+[
             "INDEPENDENT_EXTERNAL_ESCROW_NOT_AUTHENTICATED",
             "OUT_OF_BAND_MONOTONIC_RETENTION_UNVERIFIED",
             "ESCROW_KEY_ANCESTRY_OUTSIDE_OWNER_CONTROL_UNVERIFIED",
             "REMOTE_MACHINE_RESTART_NOT_OBSERVED",
             "SOURCE_OWNED_FORK_HISTORY_NOT_EXTERNAL_CUSTODY",
             "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=sha(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for field in ("snapshot","ledger","escrow-receipts","key-pin","nonce","manifest","out"):
        p.add_argument("--"+field,required=True)
    args=p.parse_args()
    def load(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    output=assess(load(args.snapshot),load(args.ledger),
       load(args.escrow_receipts),args.key_pin,args.nonce,load(args.manifest))
    dest=pathlib.Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n")
    print(output["state"],output["double_rollback_exposed"],output["decision"])
if __name__=="__main__":main()
