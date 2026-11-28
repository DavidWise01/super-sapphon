#!/usr/bin/env python3
"""SAPPHON-244: independent custodian enrollment *qualification*, fail-closed.

Enrollment records are source-owned claims, not independently authenticated
anchors. A live custodian cannot be inferred from fingerprints, hostnames,
signature count, or fabricated reboot labels. Recovery is always HOLD.
"""
import argparse
import base64
import hashlib
import json
import pathlib
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

SCHEMA="sapphon-244-custodian-enrollment-v1"
MAX=12
HEX=re.compile(r"^[0-9a-f]{64}$")
def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):
    return hashlib.sha256(canon(x)).hexdigest()
def hex64(s):
    return type(s) is str and HEX.fullmatch(s) is not None
def public_fingerprint(pem):
    return hashlib.sha256(pem.encode()).hexdigest()
def verify_signature(public_pem,signature,data):
    try:
        public=load_pem_public_key(public_pem.encode())
        if not isinstance(public,Ed25519PublicKey):
            return False
        public.verify(base64.b64decode(signature,validate=True),canon(data))
        return True
    except Exception:
        return False

def assess(enrollments,observations,trust_roots=None):
    errors=[]
    if type(enrollments) is not list or not 1<=len(enrollments)<=MAX:
        errors.append("ENROLLMENT_INVENTORY_INVALID");enrollments=[]
    if type(observations) is not list or len(observations)>MAX*2:
        errors.append("OBSERVATION_INVENTORY_INVALID");observations=[]
    if trust_roots is None:
        trust_roots={}
    if type(trust_roots) is not dict:
        errors.append("TRUST_ROOT_INVENTORY_INVALID");trust_roots={}
    by_id={};keys=set();domains=set();enrollment_records=[]
    for index,item in enumerate(enrollments):
        faults=[]
        required={"custodian_id","administrative_domain","machine_id",
                  "public_key_pem","public_key_sha256","enrollment_provenance"}
        record={"index":index}
        if type(item) is not dict or set(item)!=required:
            faults.append("ENROLLMENT_SCHEMA_INVALID")
        else:
            ident=item["custodian_id"]
            record.update({"custodian_id":ident,"complete_enrollment":item})
            if any(type(item[k]) is not str or not 1<=len(item[k])<=160
                   for k in ("custodian_id","administrative_domain","machine_id",
                             "enrollment_provenance")):
                faults.append("ENROLLMENT_IDENTITY_INVALID")
            if type(item["public_key_pem"]) is not str:
                faults.append("PUBLIC_KEY_INVALID")
            else:
                try:
                    key=load_pem_public_key(item["public_key_pem"].encode())
                    if not isinstance(key,Ed25519PublicKey):
                        faults.append("PUBLIC_KEY_NOT_ED25519")
                except Exception:
                    faults.append("PUBLIC_KEY_INVALID")
                fp=public_fingerprint(item["public_key_pem"])
                if not hex64(item["public_key_sha256"]) or item["public_key_sha256"]!=fp:
                    faults.append("KEY_FINGERPRINT_MISMATCH")
                if fp in keys:faults.append("SIGNER_KEY_REUSED")
                keys.add(fp)
            if ident in by_id:faults.append("CUSTODIAN_ID_DUPLICATE")
            by_id[ident]=item
            if item["administrative_domain"] in domains:
                faults.append("ADMINISTRATIVE_DOMAIN_CLAIM_DUPLICATE")
            domains.add(item["administrative_domain"])
            # A local inventory can compare a supplied trust-root pin, but it
            # cannot prove that this pin came from an independent custodian.
            pinned=trust_roots.get(ident)
            if pinned is None:faults.append("EXTERNAL_TRUST_ROOT_MISSING")
            elif pinned!=item["public_key_sha256"]:
                faults.append("EXTERNAL_TRUST_ROOT_MISMATCH")
        record["faults"]=sorted(set(faults));errors.extend(faults)
        enrollment_records.append(record)
    reported=[];by_custodian={};used_nonces=set()
    for index,item in enumerate(observations):
        faults=[]
        record={"index":index,"signature_valid":False,"complete_observation":item}
        required={"payload","signature_base64"}
        if type(item) is not dict or set(item)!=required:
            faults.append("OBSERVATION_SCHEMA_INVALID")
        else:
            p=item["payload"]
            keys_expected={"schema","custodian_id","session_id","restart_epoch",
                           "challenge_nonce","checkpoint_sha256","fork_a_sha256","fork_b_sha256"}
            if type(p) is not dict or set(p)!=keys_expected or p.get("schema")!=SCHEMA:
                faults.append("OBSERVATION_PAYLOAD_INVALID")
            else:
                ident=p["custodian_id"]
                enrolled=by_id.get(ident)
                if enrolled is None:faults.append("UNENROLLED_CUSTODIAN")
                if any(type(p[k]) is not str or not 1<=len(p[k])<=160
                       for k in ("custodian_id","session_id")):
                    faults.append("OBSERVATION_IDENTITY_INVALID")
                if any(not hex64(p[k]) for k in (
                    "challenge_nonce","checkpoint_sha256","fork_a_sha256","fork_b_sha256")):
                    faults.append("OBSERVATION_DIGEST_INVALID")
                if type(p["restart_epoch"]) is not int or p["restart_epoch"]<0:
                    faults.append("RESTART_EPOCH_INVALID")
                if p["challenge_nonce"] in used_nonces:
                    faults.append("NONCE_REPLAY")
                used_nonces.add(p["challenge_nonce"])
                if enrolled is not None and type(enrolled.get("public_key_pem")) is str:
                    record["signature_valid"]=verify_signature(
                        enrolled["public_key_pem"],item["signature_base64"],p)
                    if not record["signature_valid"]:
                        faults.append("OBSERVATION_SIGNATURE_INVALID")
                by_custodian.setdefault(ident,[]).append((p,record))
        record["faults"]=sorted(set(faults));errors.extend(faults)
        reported.append(record)
    for ident,records in by_custodian.items():
        # Observation order is significant: comparing distinct session labels
        # and an increasing epoch is necessary but not proof of a machine reboot.
        for (a,_),(b,_) in zip(records,records[1:]):
            if b["restart_epoch"]<=a["restart_epoch"]:
                errors.append("RESTART_EPOCH_REPLAY")
            if b["session_id"]==a["session_id"]:
                errors.append("SESSION_ID_REPLAY")
            for key in ("checkpoint_sha256","fork_a_sha256","fork_b_sha256"):
                if b[key]!=a[key]:
                    errors.append("RETAINED_HISTORY_CHANGED_BETWEEN_SESSIONS")
    if any(len(v)<2 for v in by_custodian.values()):
        errors.append("CROSS_SESSION_OBSERVATION_INCOMPLETE")
    if set(by_custodian)!=set(by_id):
        errors.append("NOT_ALL_ENROLLED_CUSTODIANS_OBSERVED")
    out={"schema":"sapphon-244-enrollment-qualification-v1",
         "state":"SOURCE_OWNED_CUSTODIAN_ENROLLMENT_RESTART_HOLD",
         "enrollments_retained":enrollment_records,
         "observations_retained":reported,
         "locally_valid_signatures":sum(r["signature_valid"] for r in reported),
         "declared_administrative_domains":sorted(domains),
         "blockers":sorted(set(errors+[
             "TRUST_ROOT_INDEPENDENT_PROVISIONING_UNVERIFIED",
             "CUSTODIAN_OPERATIONS_INDEPENDENCE_UNVERIFIED",
             "REMOTE_CHALLENGE_TRANSPORT_NOT_EXECUTED",
             "RESTART_ACTUAL_MACHINE_LIVENESS_UNVERIFIED",
             "BOTH_FULL_FORK_BYTES_REMOTE_READBACK_UNVERIFIED",
             "EXTERNAL_DURABLE_MONOTONIC_HIGHWATER_UNVERIFIED",
             "AUTHENTICATED_UTC_UNVERIFIED"])),
         "independently_authenticated_witnesses":0,
         "external_anti_rollback_authenticated":False,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    p=argparse.ArgumentParser()
    for name in ("enrollments","observations","out"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--trust-roots")
    a=p.parse_args()
    def read(path):
        if path is None:return None
        file=pathlib.Path(path)
        if file.stat().st_size>4*1024*1024:raise ValueError("FILE_BOUND")
        return json.loads(file.read_text())
    result=assess(read(a.enrollments),read(a.observations),read(a.trust_roots))
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],result["locally_valid_signatures"])
if __name__=="__main__":main()
