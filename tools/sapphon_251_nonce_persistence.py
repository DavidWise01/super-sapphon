#!/usr/bin/env python3
"""SAPPHON-251: append-only challenge nonce ledger and enrollment comparison.

Source-owned pins / local persisted ledgers are observations, not external
authority. This module ALWAYS refuses recovery and never counts witnesses.
"""
import argparse
import hashlib
import json
import pathlib
import sapphon_250_fresh_escrow_challenge as prior

SCHEMA="sapphon-251-persistent-nonce-ledger-v1"
MAX_ROWS=4096
MAX_BYTES=4*1024*1024
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()
def genesis():
    return {"schema":SCHEMA,"rows":[],"highwaters":{},"head_sha256":None}
def verify_ledger(ledger):
    problems=[]
    if type(ledger) is not dict or set(ledger)!=set(genesis()) or ledger.get("schema")!=SCHEMA:
        return ["LEDGER_SCHEMA_INVALID"],genesis()
    rows=ledger["rows"]
    if type(rows) is not list or len(rows)>MAX_ROWS:
        return ["LEDGER_CAPACITY_OR_TYPE_INVALID"],genesis()
    known_nonces=set();highwaters={};parent=None
    for index,item in enumerate(rows):
        if type(item) is not dict or set(item)!={"ordinal","parent_sha256","custodian_id",
            "nonce","escrow_receipt_sha256","checkpoint_sequence","row_sha256"}:
            problems.append("ROW_SCHEMA_INVALID");break
        if type(item["ordinal"]) is not int or item["ordinal"]!=index:
            problems.append("ROW_ORDER_INVALID");break
        if item["parent_sha256"]!=parent:
            problems.append("ROW_ANCESTRY_BROKEN");break
        ident=item["custodian_id"]
        if type(ident) is not str or not 1<=len(ident)<=128:
            problems.append("ROW_CUSTODIAN_INVALID");break
        if not prior.hex64(item["nonce"]) or not prior.hex64(item["escrow_receipt_sha256"]):
            problems.append("ROW_DIGEST_INVALID");break
        if type(item["checkpoint_sequence"]) is not int or item["checkpoint_sequence"]<0:
            problems.append("ROW_SEQUENCE_INVALID");break
        if item["nonce"] in known_nonces:
            problems.append("ROW_NONCE_REPLAY");break
        if ident in highwaters and item["checkpoint_sequence"]<highwaters[ident]:
            problems.append("ROW_HIGHWATER_ROLLBACK");break
        signed={k:v for k,v in item.items() if k!="row_sha256"}
        if item["row_sha256"]!=digest(signed):
            problems.append("ROW_HASH_INVALID");break
        known_nonces.add(item["nonce"])
        highwaters[ident]=item["checkpoint_sequence"]
        parent=item["row_sha256"]
    if parent!=ledger["head_sha256"]:
        problems.append("LEDGER_HEAD_INVALID")
    if highwaters!=ledger["highwaters"]:
        problems.append("LEDGER_HIGHWATER_INVALID")
    return sorted(set(problems)),ledger

def assess(challenges,responses,keys,ledger=None,external_pins=None):
    if ledger is None:ledger=genesis()
    if external_pins is None:external_pins={}
    errors,verified=verify_ledger(ledger)
    safe=not errors
    if type(external_pins) is not dict:
        errors.append("PIN_INVENTORY_INVALID");external_pins={}
    # Authorship of this pins map is not independently authenticated.
    pin_faults=[]
    if type(keys) is dict:
        for ident,key in keys.items():
            if type(key) is not dict or type(key.get("key_sha256")) is not str:
                pin_faults.append("ENROLLED_KEY_INVALID");continue
            pin=external_pins.get(ident)
            if pin is None:
                pin_faults.append("OUT_OF_BAND_PIN_MISSING")
            elif pin!=key["key_sha256"]:
                pin_faults.append("OUT_OF_BAND_PIN_CONFLICT")
    else:
        pin_faults.append("KEY_INVENTORY_INVALID")
    predecessor=prior.assess(challenges,responses,keys,
                             verified["highwaters"] if safe else {})
    errors.extend(pin_faults)
    errors.extend(predecessor["protocol_faults"])
    seen={row["nonce"] for row in verified["rows"]} if safe else set()
    if type(challenges) is list:
        for c in challenges:
            if type(c) is dict and c.get("nonce") in seen:
                errors.append("PERSISTED_NONCE_REPLAY")
    if safe and len(verified["rows"])+len(challenges if type(challenges) is list else [])>MAX_ROWS:
        errors.append("APPEND_CAPACITY_EXCEEDED")
    # No append on any invalid signature, missing pin, replay, or invalid
    # ledger. Preserve the supplied ledger exactly on failed qualification.
    proposed=verified
    if safe and not errors:
        proposed={"schema":SCHEMA,"rows":list(verified["rows"]),
                  "highwaters":dict(verified["highwaters"]),
                  "head_sha256":verified["head_sha256"]}
        by_id={r["payload"]["custodian_id"]:r for r in responses}
        for c in challenges:
            p=by_id[c["custodian_id"]]["payload"]
            row={"ordinal":len(proposed["rows"]),"parent_sha256":proposed["head_sha256"],
                 "custodian_id":c["custodian_id"],"nonce":c["nonce"],
                 "escrow_receipt_sha256":p["escrow_receipt_sha256"],
                 "checkpoint_sequence":p["checkpoint_sequence"]}
            row["row_sha256"]=digest(row)
            proposed["rows"].append(row)
            proposed["head_sha256"]=row["row_sha256"]
            proposed["highwaters"][c["custodian_id"]]=p["checkpoint_sequence"]
    output={"schema":"sapphon-251-nonce-persistence-qualification-v1",
            "state":"LOCAL_PERSISTENT_NONCE_LEDGER_EXTERNAL_CUSTODY_HOLD",
            "prior_assessment_sha256":predecessor["evidence_sha256"],
            "original_ledger_retained":ledger,
            "proposed_ledger":proposed,
            "local_append_qualified":safe and not errors,
            "faults":sorted(set(errors)),
            "blockers":sorted(set(errors+[
                "EXTERNAL_PIN_PROVISIONING_NOT_AUTHENTICATED",
                "LOCAL_LEDGER_CAN_BE_RESTORED_WITH_SNAPSHOT",
                "INDEPENDENT_REMOTE_CHALLENGE_NOT_PERFORMED",
                "EXTERNAL_MONOTONIC_CUSTODY_UNVERIFIED",
                "COMPLETE_SIGNED_HISTORY_EXTERNAL_READBACK_UNVERIFIED",
                "AUTHENTICATED_UTC_UNVERIFIED"])),
            "independently_authenticated_witnesses":0,
            "reconciliation":"NO_WINNER_SELECTED",
            "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    output["evidence_sha256"]=digest(output)
    return output

def main():
    p=argparse.ArgumentParser()
    for field in ("challenges","responses","keys","external-pins","out"):
        p.add_argument("--"+field,required=True)
    p.add_argument("--ledger");p.add_argument("--next-ledger")
    a=p.parse_args()
    def read(path):
        file=pathlib.Path(path)
        if file.stat().st_size>MAX_BYTES:raise ValueError("INPUT_SIZE_BOUND")
        return json.loads(file.read_text())
    report=assess(read(a.challenges),read(a.responses),read(a.keys),
                  read(a.ledger) if a.ledger else None,read(a.external_pins))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    if a.next_ledger:
        save=pathlib.Path(a.next_ledger);save.parent.mkdir(parents=True,exist_ok=True)
        save.write_text(json.dumps(report["proposed_ledger"],sort_keys=True,indent=2)+"\n")
    print(report["state"],report["local_append_qualified"],report["decision"])
if __name__=="__main__":main()
