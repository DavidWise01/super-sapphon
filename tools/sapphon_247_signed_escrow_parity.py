#!/usr/bin/env python3
"""SAPPHON-247: signed escrow receipt vs complete fork readback and local highwater.

This verifies source-owned escrow *claims*, not independent escrow custody.
It can detect rollback relative to an available signed receipt, but cannot
detect rollback of both the local state and the only retained receipt.
No winner selection or recovery capability exists here.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_241_full_fork_readback as remote
import sapphon_246_remote_fork_highwater as highwater

SCHEMA="sapphon-247-signed-fork-escrow-v1"
MAX_BYTES=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def hex64(x):return remote.hex64(x)

def verify_receipt(envelope):
    errors=[]
    if type(envelope) is not dict or set(envelope)!={"payload","public_key_pem","signature_base64"}:
        return False,["RECEIPT_ENVELOPE_INVALID"]
    p=envelope["payload"]
    required={"schema","custodian_id","escrow_sequence","previous_escrow_sha256",
        "challenge_nonce","fork_digests","checkpoint_state_sha256","retention_reference"}
    if type(p) is not dict or set(p)!=required or p.get("schema")!=SCHEMA:
        return False,["ESCROW_PAYLOAD_SCHEMA_INVALID"]
    if any(type(p[k]) is not str or not 1<=len(p[k])<=160
            for k in ("custodian_id","retention_reference")):
        errors.append("ESCROW_IDENTITY_INVALID")
    if type(p["escrow_sequence"]) is not int or p["escrow_sequence"]<0:
        errors.append("ESCROW_SEQUENCE_INVALID")
    if p["previous_escrow_sha256"] is not None and not hex64(p["previous_escrow_sha256"]):
        errors.append("ESCROW_ANCESTRY_DIGEST_INVALID")
    if not hex64(p["challenge_nonce"]) or not hex64(p["checkpoint_state_sha256"]):
        errors.append("ESCROW_DIGEST_INVALID")
    forks=p["fork_digests"]
    if (type(forks) is not dict or len(forks)!=2
        or any(type(k) is not str or not 1<=len(k)<=128 or not hex64(v) for k,v in forks.items())):
        errors.append("ESCROW_FORK_DIGEST_MAP_INVALID")
    try:
        key=load_pem_public_key(envelope["public_key_pem"].encode())
        if not isinstance(key,Ed25519PublicKey):raise ValueError("NOT_ED25519")
        key.verify(base64.b64decode(envelope["signature_base64"],validate=True),canonical(p))
    except Exception:
        errors.append("ESCROW_SIGNATURE_INVALID")
    return not errors,sorted(set(errors))

def assess(manifest,envelope,key_pin,challenge_nonce,local_state,
           previous_escrow=None,fetcher=remote.remote.fetch_https):
    problems=[];valid,issues=verify_receipt(envelope);problems.extend(issues)
    observation=remote.assess(manifest,fetcher)
    if observation["complete_branches_verified"]!=2 or len(observation["forks_retained"])!=1:
        problems.append("COMPLETE_REMOTE_FORK_EVIDENCE_MISSING")
    headmap={}
    for item in observation["observations"]:
        if item.get("branch") is not None:
            headmap[item["id"]]=item["bytes_sha256"]
        else:problems.extend(item.get("faults",[]))
    if type(local_state) is not dict or set(local_state)!=set(highwater.empty_state()) or local_state.get("schema")!=highwater.SCHEMA:
        problems.append("LOCAL_STATE_INVALID")
        local_state=highwater.empty_state()
    if type(key_pin) is not str or not hex64(key_pin):
        problems.append("ESCROW_KEY_PIN_MISSING_OR_INVALID")
    elif type(envelope) is dict and type(envelope.get("public_key_pem")) is str:
        if hashlib.sha256(envelope["public_key_pem"].encode()).hexdigest()!=key_pin:
            problems.append("ESCROW_SIGNER_KEY_PIN_MISMATCH")
    if not hex64(challenge_nonce):
        problems.append("CHALLENGE_NONCE_INVALID")
    if valid:
        p=envelope["payload"]
        if p["challenge_nonce"]!=challenge_nonce:
            problems.append("ESCROW_CHALLENGE_MISMATCH_OR_REPLAY")
        if p["fork_digests"]!=headmap:
            problems.append("ESCROW_FORK_BYTES_DISAGREE_WITH_READBACK")
        if type(local_state.get("fork_head_digests")) is dict:
            localforks=local_state["fork_head_digests"]
            for ident,detail in localforks.items():
                if ident not in headmap:
                    problems.append("LOCAL_RETAINED_BRANCH_NOT_PRESENT_REMOTELY")
                elif type(detail) is not dict or detail.get("bytes_sha256")!=headmap[ident]:
                    problems.append("LOCAL_FORK_BYTE_PARITY_MISMATCH")
            if localforks and set(localforks)!=set(headmap):
                problems.append("LOCAL_FORK_INVENTORY_MISMATCH")
        # This is a comparison to a receipt supplied by the caller, not
        # independently durable replay protection.
        expected_state=digest({"epoch":p["escrow_sequence"],
             "fork_digests":p["fork_digests"]})
        if p["checkpoint_state_sha256"]!=expected_state:
            problems.append("ESCROW_STATE_BINDING_INVALID")
        if local_state.get("epoch",-1)<p["escrow_sequence"]:
            problems.append("LOCAL_ROLLBACK_RELATIVE_TO_SIGNED_ESCROW")
        if local_state.get("epoch",-1)>p["escrow_sequence"]:
            problems.append("LOCAL_AHEAD_OF_ESCROW_UNANCHORED")
        if previous_escrow is None:
            if p["escrow_sequence"]!=0 or p["previous_escrow_sha256"] is not None:
                problems.append("ESCROW_GENESIS_UNANCHORED")
        else:
            old_valid,old_issues=verify_receipt(previous_escrow)
            if not old_valid:problems.extend("PRIOR_"+x for x in old_issues)
            else:
                q=previous_escrow["payload"]
                if p["previous_escrow_sha256"]!=digest(previous_escrow):
                    problems.append("ESCROW_CHAIN_BROKEN")
                if p["escrow_sequence"]<=q["escrow_sequence"]:
                    problems.append("ESCROW_SEQUENCE_REPLAY")
                if p["custodian_id"]!=q["custodian_id"]:
                    problems.append("ESCROW_CUSTODIAN_CHANGED")
                if p["fork_digests"]!=q["fork_digests"]:
                    problems.append("ESCROW_FORK_HISTORY_CHANGED")
                if envelope["public_key_pem"]!=previous_escrow["public_key_pem"]:
                    problems.append("ESCROW_KEY_ROTATION_NOT_AUTHORIZED")
    out={"schema":"sapphon-247-escrow-rollback-qualification-v1",
         "state":"SIGNED_ESCROW_RECEIPT_FORK_PARITY_HOLD",
         "escrow_signature_valid":valid,
         "escrow_receipt_retained":envelope,
         "previous_receipt_retained":previous_escrow,
         "local_highwater_retained":local_state,
         "remote_fork_observation":observation,
         "fork_bytes_verified":len(headmap),
         "parity_faults":sorted(set(problems)),
         "blockers":sorted(set(problems+[
             "ESCROW_SOURCE_INDEPENDENCE_UNVERIFIED",
             "OUT_OF_BAND_KEY_PROVISIONING_UNVERIFIED",
             "DURABLE_ESCROW_READBACK_AFTER_REAL_RESTART_UNVERIFIED",
             "ROLLBACK_OF_ESCROW_AND_LOCAL_STATE_NOT_EXCLUDED",
             "AUTHENTICATED_UTC_UNVERIFIED"])),
         "independently_authenticated_witnesses":0,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    ap=argparse.ArgumentParser()
    for name in ("manifest","escrow","key-pin","challenge","local-state","out"):
        ap.add_argument("--"+name,required=True)
    ap.add_argument("--previous-escrow")
    a=ap.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_BYTES:raise ValueError("INPUT_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.manifest),read(a.escrow),a.key_pin,a.challenge,
             read(a.local_state),read(a.previous_escrow) if a.previous_escrow else None)
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],r["fork_bytes_verified"],r["decision"])
if __name__=="__main__":main()
