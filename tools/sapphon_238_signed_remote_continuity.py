#!/usr/bin/env python3
"""SAPPHON-238: remote signed checkpoint continuity with source-owned trust HOLD.

A GitHub-hosted fixture and its in-repository key pin are one ancestry.
Readback, signature, continuity and local replay detection do not prove external
custody, remote retention durability, or independently provisioned keys.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sapphon_233_remote_acquisition as remote
import sapphon_236_detached_checkpoint as detached

MAX_SESSION=8
MAX_MANIFEST=64*1024
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()
def check(sessions,fetcher=remote.fetch_https):
    problems=[]
    if type(sessions) is not list or not 2<=len(sessions)<=MAX_SESSION:
        problems.append("SESSION_INVENTORY_INVALID")
        sessions=[]
    results=[]
    last=None
    seen_urls=set()
    seen_checkpoint_hashes=set()
    ancestry=set()
    for i,item in enumerate(sessions):
        faults=[]
        obs={"index":i,"state":"NOT_OBSERVED","checkpoint_valid":False,
             "checkpoint_sha256":None,"response_sha256":None,"relation":"UNDETERMINED"}
        fields={"id","url","expected_byte_sha256","public_key_sha256","ancestry_root"}
        if type(item) is not dict or set(item)!=fields:
            faults.append("SESSION_SCHEMA_INVALID")
        else:
            obs.update({k:item[k] for k in ("id","url","ancestry_root")})
            ancestry.add(item["ancestry_root"] if type(item["ancestry_root"]) is str else "")
            if type(item["id"]) is not str or not 1<=len(item["id"])<=128:
                faults.append("SESSION_ID_INVALID")
            if type(item["ancestry_root"]) is not str or not 1<=len(item["ancestry_root"])<=160:
                faults.append("ANCESTRY_ROOT_INVALID")
            if item["url"] in seen_urls: faults.append("URL_REPEATED")
            else: seen_urls.add(item["url"])
            for key in ("expected_byte_sha256","public_key_sha256"):
                if not detached.hex64(item[key]):faults.append("INVALID_"+key.upper())
            ok,reason=remote.public_url(item["url"])
            if not ok:faults.append(reason)
            if not faults:
                try:
                    response=fetcher(item["url"])
                    raw=response["bytes"]
                    if response["status"]!=200 or type(raw) is not bytes or len(raw)>remote.MAX_BYTES:
                        raise ValueError("REMOTE_BYTES_INVALID")
                    obs["state"]="REMOTE_BYTES_OBSERVED"
                    obs["byte_count"]=len(raw)
                    obs["response_sha256"]=hashlib.sha256(raw).hexdigest()
                    if obs["response_sha256"]!=item["expected_byte_sha256"]:
                        faults.append("REMOTE_BYTE_PIN_MISMATCH")
                    try:cp=json.loads(raw)
                    except (UnicodeDecodeError,ValueError):
                        cp=None;faults.append("REMOTE_JSON_INVALID")
                    if cp is not None:
                        valid,reasons=detached.check_checkpoint(cp)
                        obs["checkpoint_valid"]=valid
                        faults.extend(reasons)
                        obs["checkpoint_sha256"]=digest(cp)
                        if valid:
                            pub=hashlib.sha256(cp["public_key_pem"].encode()).hexdigest()
                            if pub!=item["public_key_sha256"]:faults.append("SIGNER_KEY_PIN_MISMATCH")
                            p=cp["payload"]
                            obs["sequence"]=p["checkpoint_sequence"]
                            obs["custodian_id"]=p["custodian_id"]
                            obs["ledger_rows"]=p["ledger_rows"]
                            if obs["checkpoint_sha256"] in seen_checkpoint_hashes:
                                faults.append("CHECKPOINT_REPLAY")
                            seen_checkpoint_hashes.add(obs["checkpoint_sha256"])
                            if last is not None:
                                old=last["payload"]
                                if p["checkpoint_sequence"]<=old["checkpoint_sequence"]:
                                    faults.append("CHECKPOINT_COUNTER_REWIND_OR_REPLAY")
                                if p["previous_checkpoint_sha256"]!=digest(last):
                                    faults.append("CHECKPOINT_CHAIN_DISCONTINUITY")
                                if p["custodian_id"]!=old["custodian_id"]:
                                    faults.append("CUSTODIAN_IDENTITY_CHANGED")
                                if p["ledger_rows"]<old["ledger_rows"]:
                                    faults.append("LEDGER_HIGHWATER_SHRINK")
                                if cp["public_key_pem"]!=last["public_key_pem"]:
                                    faults.append("SIGNER_KEY_ROTATION_UNTRUSTED")
                            else:
                                if p["checkpoint_sequence"]!=0 or p["previous_checkpoint_sha256"] is not None:
                                    faults.append("GENESIS_NOT_ESTABLISHED")
                            if not faults:
                                obs["relation"]="SIGNED_CHECKPOINT_CONTINUITY_OBSERVED"
                            last=cp
                except (OSError,ValueError,KeyError,TypeError) as ex:
                    faults.append("REMOTE_FETCH_FAILED_"+type(ex).__name__)
        obs["faults"]=sorted(set(faults))
        problems.extend(faults)
        results.append(obs)
    if len(ancestry)<3:problems.append("THREE_SOURCE_ANCESTRIES_NOT_EVEN_CLAIMED")
    problems.extend(["INDEPENDENT_CUSTODY_PROVISIONING_UNVERIFIED",
        "RETRIEVAL_CHALLENGE_FRESHNESS_UNVERIFIED",
        "REMOTE_DURABLE_HIGHWATER_UNVERIFIED",
        "SOURCE_OWNED_KEY_PIN_NOT_INDEPENDENT",
        "THREE_INDEPENDENT_WITNESSES_UNVERIFIED",
        "AUTHENTICATED_UTC_UNVERIFIED"])
    result={"schema":"sapphon-238-signed-remote-continuity-v1",
       "state":"REMOTE_SIGNED_CHECKPOINTS_OBSERVED_CUSTODY_HOLD",
       "sessions":results,
       "observed_remote_bytes":sum(x["state"]=="REMOTE_BYTES_OBSERVED" for x in results),
       "signed_checkpoint_count":sum(x["checkpoint_valid"] for x in results),
       "declared_ancestry_roots":sorted(ancestry),
       "blockers":sorted(set(problems)),
       "independently_authenticated_witnesses":0,
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--manifest",required=True);ap.add_argument("--out",required=True)
    a=ap.parse_args()
    p=Path(a.manifest)
    if p.stat().st_size>MAX_MANIFEST:raise ValueError("MANIFEST_OVERSIZE")
    result=check(json.loads(p.read_text()))
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],result["observed_remote_bytes"],result["signed_checkpoint_count"])
if __name__=="__main__":main()
