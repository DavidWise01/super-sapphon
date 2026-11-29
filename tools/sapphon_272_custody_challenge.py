#!/usr/bin/env python3
"""SAPPHON-272: witness enrollment & custody challenge negative-control HOLD.

No externally enrolled identities, verifier-independent roots, or separately
durable proof exist in this source-owned simulation. Signed mock responses
qualify syntax and Ed25519 possession only: never independent custody.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_271_witness_admission as prior
SCHEMA="sapphon-272-custody-challenge-v1"
MAX_FILE=4*1024*1024
MAX_ITEMS=24
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def verify(public,signature,payload):
    try:
        k=load_pem_public_key(public.encode())
        if not isinstance(k,Ed25519PublicKey):return False
        k.verify(base64.b64decode(signature,validate=True),canon(payload))
        return True
    except Exception:return False

def assess(snapshot,common,branches,successor,links,inventory,witnesses,
           enrollments,responses,challenge_nonce,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=prior.previous.graph.ancestry.fork_reader.remote.fetch_https):
    preceding=prior.assess(snapshot,common,branches,successor,links,inventory,
         witnesses,nonce,stages,rotations,attacks,manifest,origin,required_edges,fetcher)
    faults=list(preceding["faults"])
    if type(enrollments) is not list or len(enrollments)>MAX_ITEMS:
        faults.append("ENROLLMENT_INVENTORY_INVALID");enrollments=[]
    if type(responses) is not list or len(responses)>MAX_ITEMS:
        faults.append("CHALLENGE_RESPONSE_INVENTORY_INVALID");responses=[]
    if not isinstance(challenge_nonce,str) or len(challenge_nonce)!=64 or any(c not in "0123456789abcdef" for c in challenge_nonce):
        faults.append("CHALLENGE_NONCE_INVALID")
    if challenge_nonce==nonce:faults.append("CHALLENGE_NONCE_NOT_FRESH_FROM_CHECKPOINT")
    target=digest(successor["envelope"])
    identities={};records=[];observed_owners={}
    required={"claimed_custodian","claimed_key_pin","claimed_issuer","claimed_owner_root",
              "claimed_external_retention","claimed_issuer_authentication",
              "claimed_independent_control"}
    for i,e in enumerate(enrollments):
        local=[]
        if type(e) is not dict or set(e)!=required:
            local.append("ENROLLMENT_RECORD_SCHEMA_INVALID");identity=None
        else:
            identity=e["claimed_custodian"]
            if type(identity) is not str or not identity:local.append("ENROLLMENT_IDENTITY_INVALID")
            if type(e["claimed_key_pin"]) is not str or len(e["claimed_key_pin"])!=64:
                local.append("ENROLLMENT_PIN_INVALID")
            if type(e["claimed_issuer"]) is not str or not e["claimed_issuer"]:
                local.append("ENROLLMENT_ISSUER_INVALID")
            if type(e["claimed_owner_root"]) is not str or not e["claimed_owner_root"]:
                local.append("ENROLLMENT_OWNER_INVALID")
            if e["claimed_issuer_authentication"] is True:
                local.append("SELF_ATTESTED_ISSUER_NOT_AUTHENTICATED")
            if e["claimed_independent_control"] is True:
                local.append("SELF_ATTESTED_CONTROL_NOT_INDEPENDENT")
            if e["claimed_external_retention"] is True:
                local.append("SELF_ATTESTED_RETENTION_NOT_VERIFIED")
            observed_owners.setdefault(str(e["claimed_owner_root"]),[]).append(i)
            if identity in identities:local.append("DUPLICATE_ENROLLMENT_IDENTITY")
            identities[identity]=e
            match=[w for w in witnesses if type(w) is dict and type(w.get("payload")) is dict and w["payload"].get("claimed_custodian")==identity]
            if len(match)!=1:local.append("ENROLLMENT_WITNESS_IDENTITY_NOT_UNIQUE")
            elif e["claimed_key_pin"]!=match[0].get("key_pin"):
                local.append("ENROLLMENT_WITNESS_KEY_MISMATCH")
        records.append({"index":i,"full_enrollment_claim":e,
          "independent_enrollment_authenticated":False,
          "faults":sorted(set(local))})
        faults.extend(local)
    if any(len(v)>1 for v in observed_owners.values()):
        faults.append("COMMON_SELF_DECLARED_OWNER")
    if len(enrollments)<3:faults.append("THREE_EXTERNAL_ENROLLMENTS_NOT_PRESENT")
    response_rows=[];seen=set()
    expected={"schema","challenge_nonce","checkpoint_sha256",
              "claimed_custodian","claimed_retained_bytes_sha256"}
    for i,r in enumerate(responses):
        local=[];valid=False
        p=r.get("payload") if type(r) is dict else None
        if type(r) is not dict or set(r)!={"payload","response_signature_base64","status"} or type(p) is not dict or set(p)!=expected or p.get("schema")!=SCHEMA:
            local.append("CHALLENGE_RESPONSE_SCHEMA_INVALID")
        else:
            identity=p["claimed_custodian"]
            if r["status"]!="RESPONSE":
                local.append("EXTERNAL_CUSTODIAN_UNAVAILABLE")
            if p["challenge_nonce"]!=challenge_nonce:
                local.append("CHALLENGE_RESPONSE_NONCE_MISMATCH")
            if p["checkpoint_sha256"]!=target:
                local.append("CHALLENGE_RESPONSE_CHECKPOINT_MISMATCH")
            if type(p["claimed_retained_bytes_sha256"]) is not str or len(p["claimed_retained_bytes_sha256"])!=64:
                local.append("RETAINED_BYTE_DIGEST_SCHEMA_INVALID")
            matched=[w for w in witnesses if type(w) is dict and type(w.get("payload")) is dict and w["payload"].get("claimed_custodian")==identity]
            if len(matched)!=1:
                local.append("CHALLENGE_CUSTODIAN_NOT_ENROLLED")
            else:
                valid=verify(matched[0]["public_key_pem"],r["response_signature_base64"],p)
                if not valid:local.append("CHALLENGE_SIGNATURE_INVALID")
            if identity not in identities:local.append("CHALLENGE_IDENTITY_NOT_IN_ENROLLMENTS")
            h=digest(r)
            if h in seen:local.append("REPLAYED_CHALLENGE_RESPONSE")
            seen.add(h)
            # No observed independently retained bytes to compare to claimed
            # bytes, and no verifier-controlled external enrollment authority.
            local.append("INDEPENDENT_RETENTION_BYTES_UNOBSERVED")
        response_rows.append({"index":i,"full_response":r,"ed25519_signature_valid":valid,
           "external_custody_authenticated":False,
           "independent_witness_admitted":False,"faults":sorted(set(local))})
        faults.extend(local)
    if len(responses)<3:faults.append("THREE_EXTERNAL_CHALLENGE_RESPONSES_NOT_PRESENT")
    faults.append("EXTERNAL_ENROLLMENT_TRUST_ROOT_ABSENT")
    faults.append("THIRD_PARTY_DURABLE_CUSTODY_NOT_PROVEN")
    if preceding["independently_authenticated_witnesses"]!=0:
        faults.append("PREDECESSOR_WITNESS_BOUNDARY_BREACHED")
    result={"schema":SCHEMA,"state":"EXTERNAL_CUSTODY_ADMISSION_NEGATIVE_CONTROL_HOLD",
       "complete_predecessor_witness_and_fork_evidence":preceding,
       "challenge_nonce":challenge_nonce,
       "checkpoint_receipt_sha256":target,
       "all_enrollment_claims_retained":records,
       "all_challenge_response_attempts":response_rows,
       "source_owned_signature_valid_responses":sum(int(x["ed25519_signature_valid"]) for x in response_rows),
       "independently_authenticated_witnesses":0,
       "independent_admission_gate":"DENY",
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
        "THREE_INDEPENDENTLY_CONTROLLED_CUSTODIANS_UNVERIFIED",
        "EXTERNAL_DURABLE_HIGHWATER_UNVERIFIED",
        "AUTHENTICATED_UTC_UNVERIFIED",
        "ORIGINAL_SIGNED_FORK_INDEPENDENT_CUSTODY_UNVERIFIED"])),
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result
def main():
    ap=argparse.ArgumentParser()
    for x in ("snapshot","common","branches","successor","links","inventory","witnesses",
        "enrollments","responses","challenge-nonce","nonce","stages","rotations","attacks",
        "manifest","origin","required-edges","out"):ap.add_argument("--"+x,required=True)
    a=ap.parse_args()
    def read(p):
        f=pathlib.Path(p)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.successor),
         read(a.links),read(a.inventory),read(a.witnesses),read(a.enrollments),
         read(a.responses),a.challenge_nonce,a.nonce,read(a.stages),read(a.rotations),
         read(a.attacks),read(a.manifest),a.origin,read(a.required_edges))
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],r["source_owned_signature_valid_responses"],r["decision"])
if __name__=="__main__":main()
