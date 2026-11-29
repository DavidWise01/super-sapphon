#!/usr/bin/env python3
"""SAPPHON-273: verifier nonce freshness and response replay negative control.

Verifier signing keys, expected nonces and custodian responses here are all
source-owned fixtures. An Ed25519-valid challenge can prove local binding,
not external freshness, independent ownership or trusted retained bytes.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_272_custody_challenge as previous

SCHEMA="sapphon-273-verifier-challenge-v1"
MAX_FILE=4*1024*1024
MAX_ROUNDS=8
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canon(v)).hexdigest()
def hex64(s):return type(s) is str and len(s)==64 and all(c in "0123456789abcdef" for c in s)
def verify(public,signature,payload):
    try:
        key=load_pem_public_key(public.encode())
        if not isinstance(key,Ed25519PublicKey):return False
        key.verify(base64.b64decode(signature,validate=True),canon(payload))
        return True
    except Exception:return False

def assess(snapshot,common,branches,successor,links,inventory,witnesses,
           enrollments,rounds,verifier_pin,expected_nonces,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=previous.prior.previous.graph.ancestry.fork_reader.remote.fetch_https):
    faults=[]
    if type(rounds) is not list or not 2<=len(rounds)<=MAX_ROUNDS:
        faults.append("CHALLENGE_ROUND_INVENTORY_INVALID");rounds=[]
    if type(expected_nonces) is not list or len(expected_nonces)!=len(rounds) or any(not hex64(x) for x in expected_nonces):
        faults.append("EXPECTED_VERIFIER_NONCES_INVALID");expected_nonces=[]
    if len(set(expected_nonces))!=len(expected_nonces):
        faults.append("VERIFIER_EXPECTED_NONCE_REUSED")
    target=digest(successor["envelope"])
    observed=[];seen_responses=set();seen_challenges=set()
    claimed_response_fingerprints=[]
    for i,r in enumerate(rounds):
        local=[];responses=[];challenge_valid=False
        challenge=r.get("verifier_challenge") if type(r) is dict else None
        supplied=r.get("responses") if type(r) is dict else None
        if type(r) is not dict or set(r)!={"verifier_challenge","responses"}:
            local.append("CHALLENGE_ROUND_SCHEMA_INVALID")
        if type(challenge) is not dict or set(challenge)!={"payload","public_key_pem","signature_base64"}:
            local.append("VERIFIER_CHALLENGE_ENVELOPE_INVALID");p=None
        else:
            p=challenge["payload"]
            needed={"schema","nonce","sequence","checkpoint_sha256","claimed_verifier"}
            if type(p) is not dict or set(p)!=needed or p.get("schema")!=SCHEMA:
                local.append("VERIFIER_CHALLENGE_PAYLOAD_INVALID");p=None
            else:
                if not hex64(p["nonce"]) or i>=len(expected_nonces) or p["nonce"]!=expected_nonces[i]:
                    local.append("VERIFIER_NONCE_OR_PROVENANCE_NOT_BOUND")
                if p["nonce"]==nonce:local.append("NONCE_REUSED_FROM_CHECKPOINT")
                if type(p["sequence"]) is not int or p["sequence"]!=i:
                    local.append("VERIFIER_SEQUENCE_MISMATCH")
                if p["checkpoint_sha256"]!=target:
                    local.append("VERIFIER_TARGET_CHECKPOINT_CHANGED")
                if type(p["claimed_verifier"]) is not str or not p["claimed_verifier"]:
                    local.append("VERIFIER_IDENTITY_INVALID")
                if digest(challenge) in seen_challenges:
                    local.append("REPLAYED_VERIFIER_CHALLENGE")
                seen_challenges.add(digest(challenge))
            key=challenge["public_key_pem"]
            if type(key) is not str or hashlib.sha256(key.encode()).hexdigest()!=verifier_pin:
                local.append("VERIFIER_KEY_PIN_NOT_ENROLLED")
            challenge_valid=type(p) is dict and type(key) is str and verify(key,challenge["signature_base64"],p)
            if not challenge_valid:local.append("VERIFIER_CHALLENGE_SIGNATURE_INVALID")
        if type(supplied) is not list or len(supplied)>24:
            local.append("CHALLENGE_RESPONSE_INVENTORY_INVALID");supplied=[]
        for j,response in enumerate(supplied):
            issues=[];ok=False
            q=response.get("payload") if type(response) is dict else None
            required={"schema","challenge_nonce","checkpoint_sha256",
                      "claimed_custodian","claimed_retained_bytes_sha256"}
            if type(response) is not dict or set(response)!={"payload","response_signature_base64","status"} or type(q) is not dict or set(q)!=required or q.get("schema")!=previous.SCHEMA:
                issues.append("RESPONSE_SCHEMA_INVALID")
            else:
                if response["status"]!="RESPONSE":issues.append("CUSTODIAN_UNAVAILABLE")
                if p is None or q["challenge_nonce"]!=p["nonce"] or i>=len(expected_nonces) or q["challenge_nonce"]!=expected_nonces[i]:
                    issues.append("STALE_OR_WRONG_CHALLENGE_NONCE")
                if q["checkpoint_sha256"]!=target:
                    issues.append("RESPONSE_CHECKPOINT_SUBSTITUTED")
                digest_value=q["claimed_retained_bytes_sha256"]
                if not hex64(digest_value):
                    issues.append("RETAINED_BYTE_CLAIM_MALFORMED")
                matching=[w for w in witnesses if type(w) is dict and type(w.get("payload")) is dict and w["payload"].get("claimed_custodian")==q["claimed_custodian"]]
                if len(matching)!=1:issues.append("RESPONSE_SIGNER_UNKNOWN_OR_AMBIGUOUS")
                else:
                    ok=verify(matching[0]["public_key_pem"],response["response_signature_base64"],q)
                    if not ok:issues.append("CUSTODIAN_RESPONSE_SIGNATURE_INVALID")
                if not any(type(e) is dict and e.get("claimed_custodian")==q["claimed_custodian"] for e in enrollments):
                    issues.append("RESPONSE_NOT_IN_CLAIMED_ENROLLMENT")
                response_sha=digest(response)
                if response_sha in seen_responses:issues.append("REPLAYED_SIGNED_RESPONSE")
                seen_responses.add(response_sha)
                claimed_response_fingerprints.append({"round":i,"claim":digest_value,"response":response_sha})
                issues.append("CLAIMED_BYTES_NOT_INDEPENDENTLY_READ_BACK")
            responses.append({"index":j,"full_signed_response":response,
                "ed25519_valid":ok,"independent_custody_authenticated":False,
                "faults":sorted(set(issues))})
            local.extend(issues)
        observed.append({"index":i,"full_signed_verifier_challenge":challenge,
             "verifier_signature_valid":challenge_valid,
             "full_response_forensics":responses,
             "independent_freshness_authenticated":False,
             "faults":sorted(set(local))})
        faults.extend(local)
    if rounds and len(rounds[0].get("responses",[]))<3:
        faults.append("INITIAL_THREE_RESPONSE_NEGATIVE_CONTROL_MISSING")
    # The latest challenge is fed to the earlier signed-custody gate for
    # complete evidence preservation, even when replay means the gate rejects.
    if rounds and type(rounds[-1]) is dict:
        last=rounds[-1]
        challenge=last.get("verifier_challenge",{})
        payload=challenge.get("payload",{}) if type(challenge) is dict else {}
        recent_nonce=payload.get("nonce",nonce)
        latest=previous.assess(snapshot,common,branches,successor,links,inventory,witnesses,
            enrollments,last.get("responses",[]),recent_nonce,nonce,stages,rotations,
            attacks,manifest,origin,required_edges,fetcher)
        faults.extend(latest["faults"])
    else:
        latest=None;faults.append("LATEST_CHALLENGE_EVIDENCE_MISSING")
    faults.extend(["INDEPENDENT_VERIFIER_NONCE_ORIGIN_UNVERIFIED",
                   "EXTERNAL_CONTROL_OF_CUSTODIAL_BYTES_UNVERIFIED",
                   "VERIFIER_SIGNER_SOURCE_OWNED"])
    result={"schema":SCHEMA,"state":"VERIFIER_FRESH_NONCE_REPLAY_FORENSIC_HOLD",
       "all_verifier_challenge_rounds":observed,
       "all_claimed_byte_fingerprints":claimed_response_fingerprints,
       "latest_full_custody_and_fork_readback":latest,
       "valid_source_owned_verifier_challenges":sum(int(r["verifier_signature_valid"]) for r in observed),
       "valid_source_owned_custodian_responses":sum(int(x["ed25519_valid"]) for r in observed for x in r["full_response_forensics"]),
       "independently_authenticated_witnesses":0,
       "independent_admission_gate":"DENY",
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
          "EXTERNAL_VERIFIER_CHALLENGE_ISSUANCE_NOT_ATTESTED",
          "DURABLE_INDEPENDENT_ENROLLMENT_NOT_ESTABLISHED",
          "ORIGINAL_SIGNED_FORK_EXTERNAL_CUSTODY_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result
def main():
    p=argparse.ArgumentParser()
    for n in ("snapshot","common","branches","successor","links","inventory","witnesses",
              "enrollments","rounds","verifier-pin","expected-nonces","nonce",
              "stages","rotations","attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+n,required=True)
    a=p.parse_args()
    def read(file):
        f=pathlib.Path(file)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    result=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.successor),
         read(a.links),read(a.inventory),read(a.witnesses),read(a.enrollments),
         read(a.rounds),a.verifier_pin,read(a.expected_nonces),a.nonce,
         read(a.stages),read(a.rotations),read(a.attacks),read(a.manifest),
         a.origin,read(a.required_edges))
    path=pathlib.Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(result["state"],result["valid_source_owned_custodian_responses"],result["decision"])
if __name__=="__main__":main()
