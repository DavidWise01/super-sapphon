#!/usr/bin/env python3
"""SAPPHON-241: full-fork remote byte readback and custody ancestry HOLD.

Complete, digest-matched branches are retained as evidence. The source-owned
manifest and its GitHub mirror never authenticate an independent custodian.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sapphon_233_remote_acquisition as remote

MAX_TARGETS=12
MAX_MANIFEST=64*1024
MAX_HISTORY_BYTES=remote.MAX_BYTES
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()
def hex64(s):
    return type(s) is str and len(s)==64 and all(c in "0123456789abcdef" for c in s)

def validate_fork(branch):
    faults=[]
    keys={"schema","fork_id","ancestry_root_sha256","sequence","records"}
    if type(branch) is not dict or set(branch)!=keys or branch.get("schema")!="sapphon-241-full-fork-v1":
        return ["FORK_SCHEMA_INVALID"]
    if type(branch["fork_id"]) is not str or not 1<=len(branch["fork_id"])<=128:
        faults.append("FORK_ID_INVALID")
    if not hex64(branch["ancestry_root_sha256"]):
        faults.append("FORK_ANCESTRY_INVALID")
    if type(branch["sequence"]) is not int or branch["sequence"]<1:
        faults.append("FORK_SEQUENCE_INVALID")
    records=branch["records"]
    if type(records) is not list or len(records)!=branch["sequence"] or len(records)>1024:
        return faults+["FORK_RECORD_COUNT_INVALID"]
    previous=branch["ancestry_root_sha256"]
    for idx,entry in enumerate(records):
        if type(entry) is not dict or set(entry)!={"ordinal","previous_sha256","payload","record_sha256"}:
            faults.append("RECORD_SCHEMA_INVALID");break
        if type(entry["ordinal"]) is not int or entry["ordinal"]!=idx:
            faults.append("RECORD_ORDER_INVALID");break
        if entry["previous_sha256"]!=previous:
            faults.append("RECORD_PREDECESSOR_INVALID");break
        body={k:v for k,v in entry.items() if k!="record_sha256"}
        if not hex64(entry["record_sha256"]) or entry["record_sha256"]!=digest(body):
            faults.append("RECORD_DIGEST_INVALID");break
        previous=entry["record_sha256"]
    return faults

def assess(targets,fetcher=remote.fetch_https):
    faults=[];results=[];seen_ids=set();forks={}
    if type(targets) is not list or not 2<=len(targets)<=MAX_TARGETS:
        faults.append("TARGET_INVENTORY_INVALID");targets=[]
    for index,t in enumerate(targets):
        issues=[]
        item={"index":index,"state":"NOT_OBSERVED","branch":None,"bytes_sha256":None,"byte_count":None}
        required={"id","url","expected_byte_sha256","expected_branch_sha256","ancestry_root","session_id"}
        if type(t) is not dict or set(t)!=required:
            issues.append("TARGET_SCHEMA_INVALID")
        else:
            item.update({k:t[k] for k in ("id","url","ancestry_root","session_id")})
            if type(t["id"]) is not str or not 1<=len(t["id"])<=128 or t["id"] in seen_ids:
                issues.append("DUPLICATE_OR_INVALID_TARGET_ID")
            seen_ids.add(t["id"])
            if type(t["session_id"]) is not str or not 1<=len(t["session_id"])<=128:
                issues.append("SESSION_ID_INVALID")
            if type(t["ancestry_root"]) is not str or not 1<=len(t["ancestry_root"])<=160:
                issues.append("DECLARED_ANCESTRY_INVALID")
            if not hex64(t["expected_byte_sha256"]) or not hex64(t["expected_branch_sha256"]):
                issues.append("EXPECTED_HASH_INVALID")
            good,why=remote.public_url(t["url"])
            if not good:issues.append(why)
            if not issues:
                try:
                    reply=fetcher(t["url"])
                    data=reply["bytes"]
                    if reply.get("status")!=200 or type(data) is not bytes or len(data)>MAX_HISTORY_BYTES:
                        raise ValueError("READBACK_SIZE_OR_STATUS_INVALID")
                    item["state"]="REMOTE_BYTES_OBSERVED"
                    item["byte_count"]=len(data)
                    item["bytes_sha256"]=hashlib.sha256(data).hexdigest()
                    if item["bytes_sha256"]!=t["expected_byte_sha256"]:
                        issues.append("REMOTE_BYTE_DIGEST_MISMATCH")
                    try:
                        branch=json.loads(data)
                    except (ValueError,UnicodeDecodeError):
                        branch=None;issues.append("REMOTE_FORK_JSON_INVALID")
                    if branch is not None:
                        issues.extend(validate_fork(branch))
                        item["branch_sha256"]=digest(branch)
                        if item["branch_sha256"]!=t["expected_branch_sha256"]:
                            issues.append("BRANCH_DIGEST_MISMATCH")
                        if not issues:
                            item["branch"]=branch
                            forks.setdefault((branch["ancestry_root_sha256"],branch["sequence"]),{}).setdefault(
                                branch["records"][-1]["record_sha256"],[]).append(t["id"])
                except (OSError,ValueError,KeyError,TypeError) as error:
                    issues.append("REMOTE_FETCH_FAILED_"+type(error).__name__)
        item["faults"]=sorted(set(issues));faults.extend(issues);results.append(item)
    conflicts=[]
    for (root,sequence),heads in sorted(forks.items()):
        if len(heads)>1:
            conflicts.append({"ancestry_root_sha256":root,"sequence":sequence,
                              "heads":sorted(heads),"disposition":"PRESERVE_ALL_NO_WINNER"})
    if not conflicts:faults.append("NO_FULL_FORK_CONFLICT_OBSERVED")
    declared_roots=sorted({r.get("ancestry_root") for r in results if type(r.get("ancestry_root")) is str})
    result={"schema":"sapphon-241-full-fork-readback-v1",
            "state":"COMPLETE_REMOTE_FORK_READBACK_HOLD",
            "observations":results,"forks_retained":conflicts,
            "complete_branches_verified":sum(x["branch"] is not None for x in results),
            "declared_ancestry_roots":declared_roots,
            "blockers":sorted(set(faults+[
                "INDEPENDENT_CUSTODIAN_CONTROL_UNVERIFIED",
                "CROSS_MACHINE_RESTART_READBACK_UNVERIFIED",
                "SOURCE_OWNED_HASH_PINS_NOT_EXTERNAL_AUTHORITY",
                "SIGNED_HISTORY_EXTERNAL_AUTHENTICATION_UNVERIFIED",
                "DURABLE_EXTERNAL_MONOTONIC_HIGHWATER_UNVERIFIED",
                "AUTHENTICATED_UTC_UNVERIFIED"])),
            "independently_authenticated_witnesses":0,
            "reconciliation":"NO_WINNER_SELECTED",
            "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--manifest",required=True)
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    path=Path(a.manifest)
    if path.stat().st_size>MAX_MANIFEST:raise ValueError("MANIFEST_SIZE_BOUND")
    report=assess(json.loads(path.read_text()))
    output=Path(a.out)
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(report["state"],"branches",report["complete_branches_verified"],
          "forks",len(report["forks_retained"]))
if __name__=="__main__":main()
