#!/usr/bin/env python3
"""SAPPHON-274: bounded challenge expiration and restart counter replay HOLD.

Ticks, verifier signing keys, and highwater come from one source-owned test
fixture. This can qualify deterministic state transitions, not real UTC,
external monotonic hardware, or independent witness custody.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_273_nonce_freshness as previous

SCHEMA="sapphon-274-temporal-challenge-v1"
MAX_FILE=4*1024*1024
MAX_EVENTS=32
MAX_WINDOW=120
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canon(v)).hexdigest()
def verify(public,signature,payload):
    try:
        key=load_pem_public_key(public.encode())
        if not isinstance(key,Ed25519PublicKey):return False
        key.verify(base64.b64decode(signature,validate=True),canon(payload))
        return True
    except Exception:return False

def assess(snapshot,common,branches,successor,links,inventory,witnesses,
           enrollments,rounds,verifier_pin,expected_nonces,temporal_claims,
           restart_events,retained_highwater,nonce,stages,rotations,attacks,
           manifest,origin,required_edges,
           fetcher=previous.previous.prior.previous.graph.ancestry.fork_reader.remote.fetch_https):
    old=previous.assess(snapshot,common,branches,successor,links,inventory,
        witnesses,enrollments,rounds,verifier_pin,expected_nonces,nonce,
        stages,rotations,attacks,manifest,origin,required_edges,fetcher)
    faults=list(old["faults"])
    if type(temporal_claims) is not list or len(temporal_claims)>MAX_EVENTS:
        faults.append("TEMPORAL_CLAIM_INVENTORY_INVALID");temporal_claims=[]
    if type(restart_events) is not list or len(restart_events)>MAX_EVENTS:
        faults.append("RESTART_INVENTORY_INVALID");restart_events=[]
    if type(retained_highwater) is not dict or set(retained_highwater)!={"highest_counter","last_challenge_sha256","claimed_tick"}:
        faults.append("RETAINED_HIGHWATER_SCHEMA_INVALID")
        retained_highwater={}
    old_counter=-1;seen_counters=set();seen_nonce=set();audit=[]
    required={"schema","challenge_sha256","nonce","counter","issued_tick",
              "expires_tick","claimed_verifier"}
    for i,envelope in enumerate(temporal_claims):
        issues=[];body=None;sig=False
        if type(envelope) is not dict or set(envelope)!={"payload","public_key_pem","signature_base64"}:
            issues.append("TEMPORAL_ENVELOPE_SCHEMA_INVALID")
        else:
            body=envelope["payload"]
            if type(body) is not dict or set(body)!=required or body.get("schema")!=SCHEMA:
                issues.append("TEMPORAL_PAYLOAD_INVALID");body=None
            if body is not None:
                if type(body["counter"]) is not int or body["counter"]<0:
                    issues.append("COUNTER_SCHEMA_INVALID")
                else:
                    if body["counter"]<=old_counter:issues.append("COUNTER_BACKWARD_OR_REUSED")
                    if body["counter"] in seen_counters:issues.append("DUPLICATE_COUNTER")
                    old_counter=max(old_counter,body["counter"])
                    seen_counters.add(body["counter"])
                if type(body["nonce"]) is not str or len(body["nonce"])!=64:
                    issues.append("NONCE_SCHEMA_INVALID")
                if body["nonce"] in seen_nonce:issues.append("NONCE_REUSE")
                seen_nonce.add(body["nonce"])
                if i>=len(rounds) or body["challenge_sha256"]!=digest(rounds[i]["verifier_challenge"]):
                    issues.append("TEMPORAL_CHALLENGE_BYTES_NOT_BOUND")
                if i>=len(expected_nonces) or body["nonce"]!=expected_nonces[i]:
                    issues.append("TEMPORAL_NONCE_NOT_BOUND")
                start,end=body["issued_tick"],body["expires_tick"]
                if type(start) is not int or type(end) is not int or start<0 or end<=start or end-start>MAX_WINDOW:
                    issues.append("EXPIRATION_WINDOW_INVALID")
                if type(body["claimed_verifier"]) is not str or not body["claimed_verifier"]:
                    issues.append("TEMPORAL_VERIFIER_ID_INVALID")
            public=envelope["public_key_pem"]
            if type(public) is not str or hashlib.sha256(public.encode()).hexdigest()!=verifier_pin:
                issues.append("TEMPORAL_VERIFIER_PIN_MISMATCH")
            sig=type(body) is dict and type(public) is str and verify(public,envelope["signature_base64"],body)
            if not sig:issues.append("TEMPORAL_SIGNATURE_INVALID")
        audit.append({"index":i,"full_signed_temporal_claim":envelope,
                      "source_owned_signature_valid":sig,"faults":sorted(set(issues))})
        faults.extend(issues)
    if len(temporal_claims)!=len(rounds):faults.append("TEMPORAL_CLAIMS_NOT_ONE_PER_ROUND")
    high=retained_highwater.get("highest_counter")
    if type(high) is not int or high<0:faults.append("RETAINED_COUNTER_SCHEMA_INVALID")
    elif high<old_counter:faults.append("CLAIMED_RETAINED_HIGHWATER_BEHIND_OBSERVED")
    if type(retained_highwater.get("claimed_tick")) is not int or retained_highwater["claimed_tick"]<0:
        faults.append("UNTRUSTED_CLOCK_SCHEMA_INVALID")
    if (temporal_claims and type(temporal_claims[-1]) is dict and
        retained_highwater.get("last_challenge_sha256")!=digest(temporal_claims[-1])):
        faults.append("RETAINED_LATEST_CHALLENGE_MISMATCH")
    restarts=[];prior_seq=old_counter
    for i,e in enumerate(restart_events):
        issues=[]
        if type(e) is not dict or set(e)!={"local_counter","local_tick","reused_nonce","claimed_response_tick","retained_challenge_index"}:
            issues.append("RESTART_EVENT_SCHEMA_INVALID")
        else:
            counter=e["local_counter"];tick=e["local_tick"]
            if type(counter) is not int or counter<=prior_seq:
                issues.append("RESTART_COUNTER_ROLLBACK_OR_REUSE")
            else:prior_seq=counter
            if type(e["reused_nonce"]) is not str:issues.append("RESTART_NONCE_INVALID")
            elif e["reused_nonce"] in seen_nonce:issues.append("RESTART_NONCE_REPLAY")
            if type(tick) is not int or tick<0:
                issues.append("RESTART_CLOCK_INVALID")
            if type(e["retained_challenge_index"]) is not int or not 0<=e["retained_challenge_index"]<len(temporal_claims):
                issues.append("RESTART_CHALLENGE_INDEX_INVALID")
            else:
                b=temporal_claims[e["retained_challenge_index"]].get("payload",{})
                response_tick=e["claimed_response_tick"]
                if type(response_tick) is not int or response_tick<0:issues.append("RESPONSE_TICK_INVALID")
                elif type(b) is dict and type(b.get("expires_tick")) is int and response_tick>b["expires_tick"]:
                    issues.append("RESPONSE_EXPIRED_AT_CLAIMED_TICK")
                elif type(b) is dict and type(b.get("issued_tick")) is int and response_tick<b["issued_tick"]:
                    issues.append("RESPONSE_PREDATES_CHALLENGE")
                if type(tick) is int and type(b) is dict and type(b.get("expires_tick")) is int and tick>b["expires_tick"] and type(response_tick) is int and response_tick<=b["expires_tick"]:
                    issues.append("UNTRUSTED_CLOCK_ROLLBACK_MAY_MASK_EXPIRATION")
        restarts.append({"index":i,"event_retained":e,"faults":sorted(set(issues))})
        faults.extend(issues)
    if not restart_events:faults.append("NO_RESTART_NEGATIVE_CONTROL")
    faults.extend(["EXTERNAL_MONOTONIC_HIGHWATER_NOT_AUTHENTICATED",
                   "EXTERNAL_VERIFIER_CLOCK_NOT_ATTESTED",
                   "SOURCE_OWNED_RESTART_IS_NOT_REAL_PROCESS_RESTART"])
    result={"schema":SCHEMA,"state":"TEMPORAL_NONCE_EXPIRY_RESTART_FORENSIC_HOLD",
      "complete_predecessor_signed_replay_and_fork_evidence":old,
      "all_temporal_signed_challenges":audit,
      "all_restart_attempts":restarts,
      "supplied_source_owned_retained_highwater":retained_highwater,
      "independently_authenticated_witnesses":0,"independent_admission_gate":"DENY",
      "faults":sorted(set(faults)),
      "blockers":sorted(set(faults+[
         "EXTERNAL_DURABLE_COUNTER_NOT_ESTABLISHED",
         "AUTHENTICATED_UTC_UNVERIFIED",
         "PHYSICAL_RESTART_NOT_OBSERVED",
         "EXTERNALLY_RETAINED_BYTES_UNVERIFIED"])),
      "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
      "lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for f in ("snapshot","common","branches","successor","links","inventory","witnesses",
     "enrollments","rounds","verifier-pin","expected-nonces","temporal-claims",
     "restart-events","retained-highwater","nonce","stages","rotations","attacks",
     "manifest","origin","required-edges","out"):p.add_argument("--"+f,required=True)
    a=p.parse_args()
    def read(file):
        path=pathlib.Path(file)
        if path.stat().st_size>MAX_FILE:raise ValueError("FILE_BOUND")
        return json.loads(path.read_text())
    r=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.successor),
         read(a.links),read(a.inventory),read(a.witnesses),read(a.enrollments),
         read(a.rounds),a.verifier_pin,read(a.expected_nonces),read(a.temporal_claims),
         read(a.restart_events),read(a.retained_highwater),a.nonce,read(a.stages),
         read(a.rotations),read(a.attacks),read(a.manifest),a.origin,read(a.required_edges))
    target=pathlib.Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],len(r["all_restart_attempts"]),r["decision"])
if __name__=="__main__":main()
