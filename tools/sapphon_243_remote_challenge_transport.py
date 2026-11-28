#!/usr/bin/env python3
"""SAPPHON-243 — bounded HTTPS challenge transport and signed full-history readback.

No remote custodian endpoint is configured by default. Source-owned and mocked
transports never establish independent witness identity or custody authority.
"""
import argparse
import base64
import hashlib
import json
import pathlib
import secrets
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_230_competing_sessions as baseline
import sapphon_233_remote_acquisition as guard

SCHEMA="sapphon-243-full-history-response-v1"
MAX_BYTES=1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def hex64(s):return type(s) is str and len(s)==64 and all(c in "0123456789abcdef" for c in s)

def request(challenge_url,body,timeout=12):
    ok,reason=guard.public_url(challenge_url)
    if not ok:raise ValueError(reason)
    # Existing DNS preflight does not pin the verified IP to the final connect.
    # This transport must therefore run in a restricted, egress-controlled
    # environment; do not treat URL validation as comprehensive SSRF defense.
    raw=canon(body)
    if len(raw)>65536:raise ValueError("REQUEST_TOO_LARGE")
    opener=urllib.request.build_opener(guard.NoRedirect(),
            urllib.request.HTTPSHandler())
    req=urllib.request.Request(challenge_url,data=raw,
           headers={"Content-Type":"application/json","Accept":"application/json",
                    "User-Agent":"SAPPHON-243-observation-only"},
           method="POST")
    with opener.open(req,timeout=timeout) as response:
        if response.status!=200:raise ValueError("HTTP_NOT_200")
        data=response.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:raise ValueError("RESPONSE_TOO_LARGE")
        return data

def assess(candidates,bundle,anchor,endpoints,transport=request,nonces=None):
    source=baseline.assess(candidates,bundle,anchor)
    faults=[]
    if source["state"]!="SIGNED_SESSION_FORK_PRESERVED_HOLD" or source["fork_count"]<1:
        faults.append("SIGNED_FORK_PREDECESSOR_INVALID")
    valid={c["candidate_id"]:c for c in source["candidates_retained"]
           if c["verified_structure"]}
    if type(endpoints) is not list or len(endpoints)!=len(valid) or len(endpoints)<2:
        faults.append("ENDPOINT_INVENTORY_INCOMPLETE")
        endpoints=[]
    if nonces is None:nonces=[secrets.token_hex(32) for _ in endpoints]
    if type(nonces) is not list or len(nonces)!=len(endpoints):
        faults.append("NONCE_INVENTORY_INVALID");nonces=[]
    if len(nonces)!=len(set(nonces)) or any(not hex64(n) for n in nonces):
        faults.append("CHALLENGE_NONCE_INVALID_OR_REUSED")
    seen_ids=set();results=[]
    for i,item in enumerate(endpoints):
        errors=[];observation={"index":i,"state":"NOT_ACQUIRED"}
        expected={"candidate_id","url","expected_signing_key_pem","claimed_custodian","ancestry_root"}
        if type(item) is not dict or set(item)!=expected:
            errors.append("ENDPOINT_SCHEMA_INVALID")
        else:
            ident=item["candidate_id"]
            observation.update({"candidate_id":ident,"url":item["url"],
               "claimed_custodian":item["claimed_custodian"],"ancestry_root":item["ancestry_root"]})
            if ident in seen_ids:errors.append("DUPLICATE_CANDIDATE_ENDPOINT")
            seen_ids.add(ident)
            source_candidate=valid.get(ident)
            if source_candidate is None:errors.append("UNKNOWN_CANDIDATE")
            if type(item["claimed_custodian"]) is not str or not 1<=len(item["claimed_custodian"])<=160:
                errors.append("CUSTODIAN_LABEL_INVALID")
            if type(item["ancestry_root"]) is not str or not 1<=len(item["ancestry_root"])<=160:
                errors.append("ANCESTRY_LABEL_INVALID")
            if not isinstance(item["expected_signing_key_pem"],str):
                errors.append("SIGNING_KEY_INVALID")
            ok,reason=guard.public_url(item["url"])
            if not ok:errors.append(reason)
            if not errors and i<len(nonces):
                query={"schema":"sapphon-243-challenge-v1","candidate_id":ident,
                       "nonce":nonces[i],"expected_session_set_sha256":source_candidate["session_set_sha256"]}
                try:
                    payload=transport(item["url"],query)
                    if type(payload) is not bytes or len(payload)>MAX_BYTES:
                        raise ValueError("RESPONSE_SIZE_INVALID")
                    observation["state"]="HTTPS_RESPONSE_BYTES_OBSERVED"
                    observation["response_sha256"]=hashlib.sha256(payload).hexdigest()
                    try:envelope=json.loads(payload)
                    except (ValueError,UnicodeDecodeError):
                        envelope=None;errors.append("RESPONSE_JSON_INVALID")
                    if type(envelope) is not dict or set(envelope)!={"payload","signature_base64"}:
                        errors.append("SIGNED_ENVELOPE_INVALID")
                    else:
                        p=envelope["payload"]
                        expected_keys={"schema","candidate_id","nonce","complete_candidate","session_set_sha256"}
                        if type(p) is not dict or set(p)!=expected_keys or p.get("schema")!=SCHEMA:
                            errors.append("SIGNED_PAYLOAD_SCHEMA_INVALID")
                        else:
                            if p["candidate_id"]!=ident or p["nonce"]!=nonces[i]:
                                errors.append("NONCE_OR_CANDIDATE_BINDING_INVALID")
                            if p["complete_candidate"]!=source_candidate["complete_candidate"]:
                                errors.append("COMPLETE_SIGNED_HISTORY_SUBSTITUTED")
                            if p["session_set_sha256"]!=source_candidate["session_set_sha256"]:
                                errors.append("SESSION_SET_DIGEST_MISMATCH")
                            try:
                                key=load_pem_public_key(item["expected_signing_key_pem"].encode())
                                if not isinstance(key,Ed25519PublicKey):raise ValueError("not Ed25519")
                                key.verify(base64.b64decode(envelope["signature_base64"],validate=True),canon(p))
                            except Exception:
                                errors.append("REMOTE_RESPONSE_SIGNATURE_INVALID")
                            observation["complete_candidate_retained"]=p["complete_candidate"]
                        observation["response_envelope_retained"]=envelope
                except (OSError,ValueError,KeyError,TypeError) as exc:
                    errors.append("TRANSPORT_FAILURE_"+type(exc).__name__)
        observation["faults"]=sorted(set(errors))
        faults.extend(errors);results.append(observation)
    if seen_ids!=set(valid):faults.append("NOT_ALL_SIGNED_BRANCHES_CHALLENGED")
    result={"schema":"sapphon-243-transport-qualification-v1",
         "state":"SIGNED_REMOTE_CHALLENGE_TRANSPORT_CUSTODY_HOLD",
         "signed_forks_retained":source["forks_retained"],
         "original_complete_signed_histories_retained":source["candidates_retained"],
         "readbacks_retained":results,
         "signed_remote_readbacks_locally_qualified":sum(
             x.get("state")=="HTTPS_RESPONSE_BYTES_OBSERVED" and not x["faults"] for x in results),
         "blockers":sorted(set(faults+[
           "INDEPENDENT_REMOTE_OPERATOR_IDENTITY_UNVERIFIED",
           "SIGNING_KEY_PROVISIONED_BY_SOURCE_OWNER",
           "REMOTE_RETENTION_ACROSS_MACHINE_RESTART_UNVERIFIED",
           "GLOBAL_HIGHWATER_UNVERIFIED","AUTHENTICATED_UTC_UNVERIFIED"])),
         "independently_authenticated_witnesses":0,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    parser=argparse.ArgumentParser()
    for name in ("candidates","bundle","anchor","endpoints","out"):
        parser.add_argument("--"+name,required=True)
    a=parser.parse_args()
    def read(p):
        f=pathlib.Path(p)
        if f.stat().st_size>4*1024*1024:raise ValueError("INPUT_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.candidates),read(a.bundle),read(a.anchor),read(a.endpoints))
    output=pathlib.Path(a.out);output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],r["signed_remote_readbacks_locally_qualified"])
if __name__=="__main__":main()
