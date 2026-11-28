#!/usr/bin/env python3
"""SAPPHON-240: cross-machine custody challenge and fork-safe recovery gate.

Local verifier checks byte-bound Ed25519 responses and records independent
provisioning requirements. A self-supplied trust anchor or machine label is NOT
an authenticated independent witness. Recovery never authorized in this phase.
"""
import argparse,base64,hashlib,json,pathlib,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

SCHEMA="sapphon-240-cross-machine-challenge-v1"
MAX_RESPONSES=12
MAX_FILE=4*1024*1024
HASH=re.compile(r"^[0-9a-f]{64}$")
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def hex64(s):return type(s) is str and HASH.fullmatch(s) is not None
def verify(response):
    faults=[]
    if type(response) is not dict or set(response)!={"payload","public_key_pem","signature_base64"}:
        return False,["RESPONSE_ENVELOPE_INVALID"]
    p=response["payload"]
    required={"schema","machine_id","custodian_id","challenge_nonce","session_id","checkpoint_sha256","readback_sha256","retained_fork_sha256","monotonic_sequence"}
    if type(p) is not dict or set(p)!=required or p.get("schema")!=SCHEMA:
        return False,["RESPONSE_PAYLOAD_INVALID"]
    if any(type(p[k]) is not str or not 1<=len(p[k])<=128 for k in ("machine_id","custodian_id","session_id")):
        faults.append("IDENTITY_FIELD_INVALID")
    if any(not hex64(p[k]) for k in ("challenge_nonce","checkpoint_sha256","readback_sha256","retained_fork_sha256")):
        faults.append("DIGEST_FIELD_INVALID")
    if type(p["monotonic_sequence"]) is not int or p["monotonic_sequence"]<0:
        faults.append("SEQUENCE_INVALID")
    try:
        key=load_pem_public_key(response["public_key_pem"].encode())
        if not isinstance(key,Ed25519PublicKey):raise ValueError("not ed25519")
        key.verify(base64.b64decode(response["signature_base64"],validate=True),canon(p))
    except Exception:
        faults.append("SIGNATURE_INVALID")
    return not faults,sorted(set(faults))

def assess(requests,responses,anchors=None,prior=None):
    faults=[]
    if type(requests) is not list or not 1<=len(requests)<=MAX_RESPONSES:
        requests=[];faults.append("CHALLENGE_INVENTORY_INVALID")
    if type(responses) is not list or len(responses)>MAX_RESPONSES:
        responses=[];faults.append("RESPONSE_INVENTORY_INVALID")
    if anchors is None:anchors={}
    if type(anchors) is not dict:anchors={};faults.append("ANCHOR_INVENTORY_INVALID")
    if prior is None:prior={}
    if type(prior) is not dict:prior={};faults.append("PRIOR_HIGHWATER_INVALID")
    challenge_by_machine={}
    for req in requests:
        if type(req) is not dict or set(req)!={"machine_id","challenge_nonce","session_id","checkpoint_sha256","retained_fork_sha256"}:
            faults.append("CHALLENGE_SCHEMA_INVALID");continue
        if any(type(req[k]) is not str or not 1<=len(req[k])<=128 for k in ("machine_id","session_id")) or any(not hex64(req[k]) for k in ("challenge_nonce","checkpoint_sha256","retained_fork_sha256")):
            faults.append("CHALLENGE_FIELDS_INVALID");continue
        if req["machine_id"] in challenge_by_machine:faults.append("CHALLENGE_MACHINE_DUPLICATE")
        challenge_by_machine[req["machine_id"]]=req
    retained=[];used_nonces=set();machine_ids=set();custodians=set();key_fingerprints=set()
    for i,response in enumerate(responses):
        valid,issues=verify(response)
        p=response.get("payload",{}) if type(response) is dict else {}
        issues=list(issues)
        if valid:
            req=challenge_by_machine.get(p["machine_id"])
            if req is None:issues.append("UNSOLICITED_MACHINE_RESPONSE")
            elif any(p[k]!=req[k] for k in ("machine_id","challenge_nonce","session_id","checkpoint_sha256","retained_fork_sha256")):
                issues.append("CHALLENGE_BINDING_INVALID")
            if p["readback_sha256"]!=p["checkpoint_sha256"]:
                issues.append("READBACK_DIGEST_NOT_CHECKPOINT")
            if p["challenge_nonce"] in used_nonces:issues.append("CHALLENGE_REPLAY_WITHIN_BATCH")
            used_nonces.add(p["challenge_nonce"])
            if p["machine_id"] in machine_ids:issues.append("MACHINE_ID_REUSED")
            machine_ids.add(p["machine_id"])
            if p["custodian_id"] in custodians:issues.append("CUSTODIAN_LABEL_REUSED")
            custodians.add(p["custodian_id"])
            fp=hashlib.sha256(response["public_key_pem"].encode()).hexdigest()
            if fp in key_fingerprints:issues.append("SIGNER_KEY_REUSED")
            key_fingerprints.add(fp)
            pin=anchors.get(p["machine_id"])
            if pin is None:issues.append("PROVISIONED_KEY_PIN_MISSING")
            elif pin!=fp:issues.append("KEY_PIN_MISMATCH")
            old=prior.get(p["machine_id"])
            if old is not None:
                if type(old) is not int or p["monotonic_sequence"]<=old:
                    issues.append("REMOTE_SEQUENCE_REPLAY_OR_ROLLBACK")
            # Do not assert a retrieved full fork: receipt claims a digest only.
            issues.append("FULL_FORK_REMOTE_READBACK_UNVERIFIED")
        faults.extend(issues)
        retained.append({"index":i,"signature_valid":valid,"response_sha256":digest(response),
                         "complete_response":response,"checks":sorted(set(issues))})
    if len(responses)!=len(challenge_by_machine):
        faults.append("CHALLENGE_RESPONSE_CARDINALITY_MISMATCH")
    # Neither distinct machine labels nor source-owned key fingerprints
    # establish operational control, authenticated provisioning or retention.
    blockers=sorted(set(faults+[
        "TRUST_ANCHORS_NOT_INDEPENDENTLY_PROVISIONED",
        "MACHINE_CONTROL_INDEPENDENCE_UNVERIFIED",
        "REAL_REMOTE_CHALLENGE_TRANSPORT_UNVERIFIED",
        "DURABLE_EXTERNAL_CHECKPOINT_UNVERIFIED",
        "GLOBAL_ANTI_ROLLBACK_UNVERIFIED",
        "FORK_SAFE_RECOVERY_AUTHORITY_NOT_GRANTED",
        "AUTHENTICATED_UTC_UNVERIFIED"]))
    out={"schema":"sapphon-240-cross-machine-qualification-v1",
         "state":"CROSS_MACHINE_SOURCE_OWNED_QUALIFICATION_HOLD",
         "responses_retained":retained,"requested_machine_count":len(challenge_by_machine),
         "locally_signed_responses":sum(v["signature_valid"] for v in retained),
         "blockers":blockers,"independently_authenticated_witnesses":0,
         "external_monotonic_highwater_authenticated":False,
         "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
         "lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    ap=argparse.ArgumentParser()
    for name in ("requests","responses","out"):ap.add_argument("--"+name,required=True)
    ap.add_argument("--anchors");ap.add_argument("--prior")
    a=ap.parse_args()
    def read(path):
        if path is None:return None
        file=pathlib.Path(path)
        if file.stat().st_size>MAX_FILE:raise ValueError("INPUT_SIZE_BOUND")
        return json.loads(file.read_text())
    result=assess(read(a.requests),read(a.responses),read(a.anchors),read(a.prior))
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],result["locally_signed_responses"])
if __name__=="__main__":main()
