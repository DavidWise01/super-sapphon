#!/usr/bin/env python3
"""SAPPHON-237 — remote checkpoint byte readback and ancestry qualification.

Network results and caller labels are NOT external custody attestations.
No workflow or locally supplied key can independently authenticate custody.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sapphon_233_remote_acquisition as remote
import sapphon_235_local_highwater as journal
import sapphon_236_detached_checkpoint as checkpoint

MAX_TARGETS=8
MAX_MANIFEST=65536

def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def sha(x):
    return hashlib.sha256(canon(x)).hexdigest()

def assess(rows, targets, fetcher=remote.fetch_https):
    faults=[]
    local=journal.audit_rows(rows)
    if not local["valid"]:
        faults.extend("LOCAL_"+f for f in local["faults"])
    if type(targets) is not list or not 1<=len(targets)<=MAX_TARGETS:
        faults.append("TARGET_INVENTORY_INVALID")
        targets=[]
    observations=[]
    seen=set()
    for i,t in enumerate(targets):
        entry={"index":i,"state":"NOT_ACQUIRED","checkpoint_relation":"UNDETERMINED",
               "response_sha256":None,"response_bytes":None,"comparison":None}
        fields={"id","url","ancestry_root","expected_sha256","anchor","prior_checkpoint"}
        if type(t) is not dict or set(t)!=fields:
            entry["faults"]=["TARGET_SCHEMA_INVALID"]
            observations.append(entry)
            faults.extend(entry["faults"])
            continue
        entry.update({k:t[k] for k in ("id","url","ancestry_root")})
        errors=[]
        if type(t["id"]) is not str or not 1<=len(t["id"])<=128 or t["id"] in seen:
            errors.append("TARGET_ID_DUPLICATE_OR_INVALID")
        else:seen.add(t["id"])
        if type(t["ancestry_root"]) is not str or not 1<=len(t["ancestry_root"])<=160:
            errors.append("ANCESTRY_ROOT_INVALID")
        expected=t["expected_sha256"]
        if expected is not None and (type(expected) is not str or len(expected)!=64 or any(c not in "0123456789abcdef" for c in expected)):
            errors.append("EXPECTED_DIGEST_INVALID")
        ok,reason=remote.public_url(t["url"])
        if not ok:errors.append(reason)
        if errors:
            entry["faults"]=sorted(set(errors))
            faults.extend(errors)
            observations.append(entry)
            continue
        try:
            obtained=fetcher(t["url"])
            data=obtained["bytes"]
            if type(data) is not bytes or len(data)>remote.MAX_BYTES:
                raise ValueError("READBACK_BYTE_BOUND")
            if obtained["status"]!=200:raise ValueError("HTTP_STATUS_NOT_200")
            entry["state"]="REMOTE_BYTES_OBSERVED"
            entry["response_sha256"]=hashlib.sha256(data).hexdigest()
            entry["response_bytes"]=len(data)
            entry["http_status"]=obtained["status"]
            if expected is not None and expected!=entry["response_sha256"]:
                errors.append("REMOTE_EXPECTED_DIGEST_MISMATCH")
            try:
                parsed=json.loads(data)
            except (ValueError,UnicodeDecodeError):
                parsed=None
                errors.append("REMOTE_CHECKPOINT_JSON_INVALID")
            if parsed is not None:
                verified,issues=checkpoint.check_checkpoint(parsed)
                entry["checkpoint_signature_valid"]=verified
                errors.extend(issues)
                if verified and not errors and local["valid"]:
                    comparison=checkpoint.assess(rows,parsed,t["anchor"],t["prior_checkpoint"])
                    entry["comparison"]=comparison
                    entry["checkpoint_relation"]=comparison["relation"]
                    if "CHECKPOINT_ANCHOR_MISMATCH" in comparison["blockers"]:
                        errors.append("CHECKPOINT_ANCHOR_MISMATCH")
                elif verified:
                    entry["checkpoint_relation"]="VALID_SIGNED_CHECKPOINT_UNQUALIFIED"
            # The bytes may be from GitHub mirrors or caller-supplied fixtures.
            # Never treat a fetched signed envelope as evidence of independence.
        except (OSError,ValueError,KeyError,TypeError) as exc:
            errors.append("REMOTE_READBACK_FAILED_"+type(exc).__name__)
        entry["faults"]=sorted(set(errors))
        faults.extend(errors)
        observations.append(entry)
    roots={}
    for item in observations:
        if item["state"]=="REMOTE_BYTES_OBSERVED":
            roots.setdefault(item["ancestry_root"],[]).append(item["id"])
    result={"schema":"sapphon-237-remote-checkpoint-readback-v1",
        "state":"REMOTE_CHECKPOINT_READBACK_CUSTODY_HOLD",
        "local_ledger_valid":local["valid"],"local_highwater":local["highwater"],
        "observations":observations,
        "remote_bytes_observed":sum(x["state"]=="REMOTE_BYTES_OBSERVED" for x in observations),
        "declared_ancestry_groups":roots,
        "blockers":sorted(set(faults+[
          "SOURCE_ANCESTRY_NOT_INDEPENDENTLY_AUTHENTICATED",
          "CUSTODIAN_KEY_PROVISIONING_UNVERIFIED",
          "OUT_OF_BAND_EXTERNAL_RETENTION_UNVERIFIED",
          "TRUSTED_MONOTONIC_HIGHWATER_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
        "lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=sha(result)
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--journal",required=True)
    parser.add_argument("--targets",required=True)
    parser.add_argument("--out",required=True)
    args=parser.parse_args()
    path=Path(args.targets)
    if path.stat().st_size>MAX_MANIFEST:raise ValueError("MANIFEST_TOO_LARGE")
    targets=json.loads(path.read_text())
    result=assess(journal.read_rows(args.journal),targets)
    dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],"bytes_observed",result["remote_bytes_observed"])
if __name__=="__main__":main()
