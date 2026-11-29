#!/usr/bin/env python3
"""SAPPHON-253: total local-snapshot rollback vs supplied escrow and fork readback.

This is a negative-control custody experiment. External escrow inputs and
signing keys are not independently authenticated. Both conflicting full fork
records are retained. Recovery and winner selection are impossible.
"""
import argparse,hashlib,json,pathlib
import sapphon_252_nonce_escrow_rollback as predecessor
import sapphon_251_nonce_persistence as nonce_ledger
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-253-total-snapshot-restoration-v1"
MAX_INPUT=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()

def assess(snapshot,retained_ledger,retained_escrow,key_pin,nonce,manifest,
           fetcher=fork_reader.remote.fetch_https):
    faults=[]
    fields={"nonce_ledger","escrow_receipt","fork_byte_sha256","snapshot_sequence"}
    if type(snapshot) is not dict or set(snapshot)!=fields:
        faults.append("TOTAL_SNAPSHOT_SCHEMA_INVALID")
        snapshot={"nonce_ledger":{},"escrow_receipt":None,
                  "fork_byte_sha256":{},"snapshot_sequence":None}
    local=snapshot["nonce_ledger"]
    escrow_local=snapshot["escrow_receipt"]
    fork_pins=snapshot["fork_byte_sha256"]
    if type(fork_pins) is not dict or len(fork_pins)!=2:
        faults.append("LOCAL_FORK_INVENTORY_INVALID")
        fork_pins={}
    prior=predecessor.assess(local,retained_ledger,retained_escrow,
                             key_pin,nonce,manifest,fetcher)
    faults.extend(prior["faults"])
    observed_forks={entry["id"]:entry["bytes_sha256"]
         for entry in prior["fork_observation"]["observations"]
         if entry.get("branch") is not None}
    if len(observed_forks)!=2 or len(prior["fork_observation"]["forks_retained"])!=1:
        faults.append("COMPLETE_COMPETING_FORK_READBACK_MISSING")
    if fork_pins!=observed_forks:
        faults.append("RESTORED_FORK_BYTES_SUBSTITUTED_OR_MISSING")
    local_sequence=snapshot["snapshot_sequence"]
    if type(local_sequence) is not int or local_sequence<0:
        faults.append("SNAPSHOT_SEQUENCE_INVALID")
    elif type(local) is dict and type(local.get("rows")) is list:
        if local_sequence!=len(local["rows"]):
            faults.append("SNAPSHOT_ROW_COUNT_INCONSISTENT")
    if type(escrow_local) is not dict:
        faults.append("LOCAL_ESCROW_MISSING")
    else:
        local_errors=predecessor.verify_envelope(
            escrow_local,
            predecessor.fingerprint(escrow_local.get("public_key_pem",""))
            if type(escrow_local.get("public_key_pem")) is str else "",
            escrow_local.get("payload",{}).get("challenge_nonce")
            if type(escrow_local.get("payload")) is dict else None)
        faults.extend("LOCAL_"+e for e in local_errors)
        if not local_errors:
            payload=escrow_local["payload"]
            if payload["ledger_sha256"]!=digest(local):
                faults.append("LOCAL_ESCROW_LEDGER_BINDING_MISMATCH")
            if payload["row_count"]!=len(local.get("rows",[])):
                faults.append("LOCAL_ESCROW_COUNT_MISMATCH")
            if payload["fork_byte_sha256"]!=fork_pins:
                faults.append("LOCAL_ESCROW_FORK_BINDING_MISMATCH")
            if payload["highwaters"]!=local.get("highwaters"):
                faults.append("LOCAL_ESCROW_HIGHWATER_MISMATCH")
            if escrow_local["public_key_pem"]!=retained_escrow.get("public_key_pem"):
                faults.append("ESCROW_KEY_ANCESTRY_CHANGED")
            if payload["claimed_retention_epoch"]>=retained_escrow["payload"]["claimed_retention_epoch"]:
                faults.append("ESCROW_EPOCH_NOT_ADVANCED")
            if payload["challenge_nonce"]==retained_escrow["payload"]["challenge_nonce"]:
                faults.append("ESCROW_CHALLENGE_NONCE_REUSED")
    # Even apparently complete consistency cannot authenticate an independent
    # escrow or stop an adversary restoring both escrow and local records.
    result={"schema":SCHEMA,"state":"TOTAL_SNAPSHOT_RESTORE_CUSTODY_HOLD",
        "restored_complete_snapshot":snapshot,
        "supplied_retained_ledger":retained_ledger,
        "supplied_retained_escrow":retained_escrow,
        "predecessor_qualification":prior,
        "local_fork_digest_inventory":fork_pins,
        "observed_full_fork_digest_inventory":observed_forks,
        "whole_snapshot_rollback_exposed":prior["whole_ledger_rollback_observed"],
        "faults":sorted(set(faults)),
        "blockers":sorted(set(faults+[
           "ESCROW_SOURCE_OWNED_NOT_INDEPENDENT",
           "EXTERNAL_MONOTONIC_RETENTION_UNVERIFIED",
           "LIVE_INDEPENDENT_NONCE_CHALLENGE_UNVERIFIED",
           "REAL_CUSTODIAN_RESTART_UNVERIFIED",
           "ORIGINAL_SIGNED_SESSION_FORK_CUSTODY_UNVERIFIED",
           "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for name in ("snapshot","retained-ledger","retained-escrow","key-pin","nonce","manifest","out"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    def load(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("INPUT_BOUND")
        return json.loads(f.read_text())
    r=assess(load(a.snapshot),load(a.retained_ledger),load(a.retained_escrow),
             a.key_pin,a.nonce,load(a.manifest))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],r["whole_snapshot_rollback_exposed"],r["decision"])
if __name__=="__main__":main()
