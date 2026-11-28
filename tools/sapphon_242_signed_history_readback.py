#!/usr/bin/env python3
"""SAPPHON-242 — complete signed-session fork ancestry and challenge qualification.

Source-owned complete-session histories are independently reverified with the
SAPPHON-230 gate. Fresh challenge bindings do not establish external custody.
No winner selection, global anti-rollback, or recovery promotion is allowed.
"""
import argparse
import hashlib
import json
import pathlib
import sapphon_230_competing_sessions as baseline

SCHEMA="sapphon-242-signed-fork-challenge-v1"
MAX_BYTES=4*1024*1024
def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):
    return hashlib.sha256(canon(x)).hexdigest()
def hex64(value):
    return type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def assess(candidates,bundle,anchor,challenges,readbacks):
    predecessor=baseline.assess(candidates,bundle,anchor)
    blockers=[]
    if predecessor["fork_count"]<1:
        blockers.append("SIGNED_FORK_NOT_ESTABLISHED")
    if predecessor["state"]!="SIGNED_SESSION_FORK_PRESERVED_HOLD":
        blockers.append("SIGNED_SESSION_PREDECESSOR_INVALID")
    if type(challenges) is not list or len(challenges)!=2:
        blockers.append("CHALLENGE_INVENTORY_INVALID")
        challenges=[]
    if type(readbacks) is not list or len(readbacks)!=2:
        blockers.append("READBACK_INVENTORY_INVALID")
        readbacks=[]
    valid_candidates={x["candidate_id"]:x for x in predecessor["candidates_retained"]
                      if x["verified_structure"]}
    reqs={}
    nonces=set()
    for c in challenges:
        if type(c) is not dict or set(c)!={"candidate_id","nonce","expected_session_set_sha256"}:
            blockers.append("CHALLENGE_SCHEMA_INVALID");continue
        ident=c["candidate_id"]
        if type(ident) is not str or not hex64(c["nonce"]) or not hex64(c["expected_session_set_sha256"]):
            blockers.append("CHALLENGE_FIELDS_INVALID");continue
        if c["nonce"] in nonces:blockers.append("CHALLENGE_NONCE_REUSED")
        nonces.add(c["nonce"])
        if ident in reqs:blockers.append("CHALLENGE_CANDIDATE_DUPLICATE")
        reqs[ident]=c
        candidate=valid_candidates.get(ident)
        if candidate is None:blockers.append("CHALLENGE_UNKNOWN_CANDIDATE")
        elif c["expected_session_set_sha256"]!=candidate["session_set_sha256"]:
            blockers.append("CHALLENGE_SESSION_DIGEST_MISMATCH")
    outputs=[];seen=set()
    for index,item in enumerate(readbacks):
        issues=[]
        if type(item) is not dict or set(item)!={"candidate_id","nonce","complete_candidate","claimed_custodian"}:
            issues.append("READBACK_SCHEMA_INVALID")
            outputs.append({"index":index,"faults":issues})
            blockers.extend(issues);continue
        ident=item["candidate_id"]
        req=reqs.get(ident);original=valid_candidates.get(ident)
        if ident in seen:issues.append("READBACK_CANDIDATE_REPEATED")
        seen.add(ident)
        if req is None or original is None:
            issues.append("UNSOLICITED_READBACK")
        else:
            if item["nonce"]!=req["nonce"]:
                issues.append("READBACK_NONCE_BINDING_INVALID")
            if item["complete_candidate"]!=original["complete_candidate"]:
                issues.append("READBACK_SIGNED_HISTORY_SUBSTITUTED")
            if digest(item["complete_candidate"].get("sessions"))!=req["expected_session_set_sha256"] if type(item["complete_candidate"]) is dict else True:
                issues.append("READBACK_SESSION_DIGEST_INVALID")
        # Claimed custodian is metadata, not an authenticated trust anchor.
        if type(item["claimed_custodian"]) is not str or not 1<=len(item["claimed_custodian"])<=160:
            issues.append("READBACK_CUSTODIAN_LABEL_INVALID")
        blockers.extend(issues)
        outputs.append({"index":index,"candidate_id":ident,
            "complete_readback_retained":item,
            "readback_sha256":digest(item),
            "locally_verified":not issues,
            "faults":sorted(set(issues))})
    if set(reqs)!=set(valid_candidates):blockers.append("CHALLENGE_NOT_ALL_VALID_CANDIDATES")
    if set(seen)!=set(reqs):blockers.append("READBACK_NOT_ALL_CHALLENGES")
    out={"schema":SCHEMA,"state":"SIGNED_COMPLETE_FORK_CHALLENGES_LOCAL_HOLD",
         "predecessor_evidence_sha256":predecessor["evidence_sha256"],
         "signed_forks_retained":predecessor["forks_retained"],
         "complete_signed_candidates_retained":predecessor["candidates_retained"],
         "challenge_readbacks_retained":outputs,
         "locally_verified_readbacks":sum(r.get("locally_verified") is True for r in outputs),
         "blockers":sorted(set(blockers+[
             "OUT_OF_BAND_TRANSPORT_NOT_VERIFIED",
             "CUSTODIAN_INDEPENDENCE_NOT_VERIFIED",
             "DURABLE_REMOTE_RETENTION_NOT_VERIFIED",
             "RESTART_SAFE_EXTERNAL_HIGHWATER_NOT_VERIFIED",
             "TRUSTED_UTC_NOT_VERIFIED"])),
         "independently_authenticated_witnesses":0,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    parser=argparse.ArgumentParser()
    for k in ("candidates","bundle","anchor","challenges","readbacks","out"):
        parser.add_argument("--"+k,required=True)
    a=parser.parse_args()
    def read(p):
        path=pathlib.Path(p)
        if path.stat().st_size>MAX_BYTES:raise ValueError("INPUT_SIZE_BOUND")
        return json.loads(path.read_text())
    r=assess(read(a.candidates),read(a.bundle),read(a.anchor),
             read(a.challenges),read(a.readbacks))
    path=pathlib.Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],"verified",r["locally_verified_readbacks"])
if __name__=="__main__":main()
