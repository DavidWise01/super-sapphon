#!/usr/bin/env python3
"""SAPPHON-239: checkpoint replay, dual-signed key rotation, fork preservation.

All evidence in this qualifier is caller supplied. It verifies local signatures
and continuity but cannot establish independent custody, physical durability or
a global anti-rollback highwater. Recovery is always HOLD.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_236_detached_checkpoint as prior

MAX_HISTORY=32
MAX_JSON=4*1024*1024
ROTATION_SCHEMA="sapphon-239-dual-key-rotation-v1"
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def fingerprint(key):return hashlib.sha256(key.encode()).hexdigest()
def verify_sig(pem,signature,payload):
    try:
        key=load_pem_public_key(pem.encode())
        if not isinstance(key,Ed25519PublicKey):return False
        key.verify(base64.b64decode(signature,validate=True),canonical(payload))
        return True
    except Exception:return False

def check_rotation(old,new,envelope):
    faults=[]
    if type(envelope) is not dict or set(envelope)!={"payload","old_signature_base64","new_signature_base64"}:
        return False,["ROTATION_ENVELOPE_INVALID"]
    p=envelope["payload"]
    expected={"schema","custodian_id","previous_checkpoint_sha256","next_checkpoint_sha256",
              "old_key_sha256","new_key_sha256"}
    if type(p) is not dict or set(p)!=expected or p.get("schema")!=ROTATION_SCHEMA:
        return False,["ROTATION_PAYLOAD_INVALID"]
    if p["custodian_id"]!=new["payload"]["custodian_id"] or p["custodian_id"]!=old["payload"]["custodian_id"]:
        faults.append("ROTATION_CUSTODIAN_MISMATCH")
    if p["previous_checkpoint_sha256"]!=sha(old) or p["next_checkpoint_sha256"]!=sha(new):
        faults.append("ROTATION_CHECKPOINT_BINDING_INVALID")
    if p["old_key_sha256"]!=fingerprint(old["public_key_pem"]) or p["new_key_sha256"]!=fingerprint(new["public_key_pem"]):
        faults.append("ROTATION_KEY_BINDING_INVALID")
    if not verify_sig(old["public_key_pem"],envelope["old_signature_base64"],p):
        faults.append("OLD_SIGNER_ROTATION_SIGNATURE_INVALID")
    if not verify_sig(new["public_key_pem"],envelope["new_signature_base64"],p):
        faults.append("NEW_SIGNER_ROTATION_SIGNATURE_INVALID")
    return not faults, faults

def assess(history,previous_state=None,rotations=None):
    faults=[]
    if type(history) is not list or not 1<=len(history)<=MAX_HISTORY:
        faults.append("HISTORY_INVENTORY_INVALID");history=[]
    if rotations is None:rotations=[]
    if type(rotations) is not list or len(rotations)>MAX_HISTORY:
        faults.append("ROTATION_INVENTORY_INVALID");rotations=[]
    if previous_state is None:
        previous_state={"schema":"sapphon-239-local-replay-state-v1",
                        "seen_checkpoints":[],"highwater_sequence":-1,"highwater_sha256":None}
    if type(previous_state) is not dict or set(previous_state)!={"schema","seen_checkpoints","highwater_sequence","highwater_sha256"} or previous_state.get("schema")!="sapphon-239-local-replay-state-v1":
        faults.append("PREVIOUS_STATE_INVALID")
        previous_state={"schema":"sapphon-239-local-replay-state-v1",
                        "seen_checkpoints":[],"highwater_sequence":-1,"highwater_sha256":None}
    old_seen=previous_state["seen_checkpoints"]
    old_seq=previous_state["highwater_sequence"]
    old_hash=previous_state["highwater_sha256"]
    if type(old_seen) is not list or len(old_seen)>MAX_HISTORY*100 or any(not prior.hex64(x) for x in old_seen) or len(set(old_seen))!=len(old_seen) or type(old_seq) is not int or old_seq< -1 or (old_seq==-1 and old_hash is not None) or (old_seq>=0 and not prior.hex64(old_hash)):
        faults.append("PREVIOUS_STATE_CONTENT_INVALID");old_seen=[];old_seq=-1;old_hash=None
    retained=[];valid_items=[];seen=set(old_seen)
    by_counter={}
    for i,c in enumerate(history):
        verified,problems=prior.check_checkpoint(c)
        h=sha(c)
        item={"index":i,"checkpoint_sha256":h,"signature_valid":verified,
              "complete_checkpoint":c,"faults":list(problems)}
        if verified:
            p=c["payload"];counter=p["checkpoint_sequence"]
            item["sequence"]=counter
            item["key_sha256"]=fingerprint(c["public_key_pem"])
            by_counter.setdefault(counter,set()).add(h)
            if h in seen:item["faults"].append("CHECKPOINT_REPLAY_OBSERVED")
            seen.add(h)
            if counter<=old_seq:item["faults"].append("CHECKPOINT_REPLAY_OR_ROLLBACK_BELOW_PRIOR_HIGHWATER")
            valid_items.append(c)
        faults.extend(item["faults"]);retained.append(item)
    forks=[{"sequence":seq,"competing_checkpoint_sha256":sorted(hashes),
            "disposition":"RETAIN_ALL_NO_WINNER"} for seq,hashes in sorted(by_counter.items()) if len(hashes)>1]
    if forks:faults.append("SIGNED_CHECKPOINT_FORK_PRESERVED_HOLD")
    # Evaluate full ordered history, not just a preferred candidate head.
    transitions=[]
    for old,new in zip(valid_items,valid_items[1:]):
        op,np=old["payload"],new["payload"]
        problems=[]
        if np["checkpoint_sequence"]<=op["checkpoint_sequence"]:
            problems.append("CHECKPOINT_SEQUENCE_NOT_INCREASING")
        if np["previous_checkpoint_sha256"]!=sha(old):
            problems.append("CHECKPOINT_ANCESTRY_DISCONTINUITY")
        if np["ledger_rows"]<op["ledger_rows"]:
            problems.append("LEDGER_HIGHWATER_SHRINK")
        if np["custodian_id"]!=op["custodian_id"]:
            problems.append("CUSTODIAN_IDENTITY_CHANGE")
        if old["public_key_pem"]!=new["public_key_pem"]:
            matching=[r for r in rotations if type(r) is dict and type(r.get("payload")) is dict
                      and r["payload"].get("previous_checkpoint_sha256")==sha(old)
                      and r["payload"].get("next_checkpoint_sha256")==sha(new)]
            if len(matching)!=1:problems.append("SIGNER_ROTATION_DUAL_AUTHORIZATION_MISSING")
            else:
                ok,issues=check_rotation(old,new,matching[0])
                if not ok:problems.extend(issues)
        faults.extend(problems)
        transitions.append({"from_sha256":sha(old),"to_sha256":sha(new),"faults":problems})
    if valid_items and old_seq>=0:
        first=valid_items[0]
        if first["payload"]["checkpoint_sequence"]<=old_seq:
            faults.append("NEW_SESSION_BELOW_PREVIOUS_HIGHWATER")
        if first["payload"]["previous_checkpoint_sha256"]!=old_hash:
            faults.append("NEW_SESSION_PREDECESSOR_MISMATCH")
    # State is a proposed local audit state only. It is never independently
    # committed or promoted to a trusted global highwater.
    hard=faults[:]
    newest=valid_items[-1] if valid_items else None
    new_state={"schema":"sapphon-239-local-replay-state-v1",
               "seen_checkpoints":sorted(seen) if not hard else old_seen,
               "highwater_sequence":newest["payload"]["checkpoint_sequence"] if newest and not hard else old_seq,
               "highwater_sha256":sha(newest) if newest and not hard else old_hash}
    result={"schema":"sapphon-239-replay-rotation-fork-v1","state":"SIGNED_CHECKPOINT_REPLAY_ROTATION_HOLD",
            "checkpoints_retained":retained,"transitions":transitions,"forks_retained":forks,
            "replay_state_proposal":new_state,"replay_state_externally_committed":False,
            "blockers":sorted(set(faults+["INDEPENDENT_TRUST_ANCHOR_UNVERIFIED",
              "CROSS_MACHINE_DURABLE_STATE_UNVERIFIED","EXTERNAL_CUSTODY_UNVERIFIED",
              "AUTHENTICATED_UTC_UNVERIFIED"])),
            "independently_authenticated_witnesses":0,
            "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
            "lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=sha(result)
    return result

def main():
    a=argparse.ArgumentParser()
    a.add_argument("--history",required=True);a.add_argument("--rotations")
    a.add_argument("--previous-state");a.add_argument("--out",required=True)
    args=a.parse_args()
    def read(path):
        if not path:return None
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_JSON:raise ValueError("INPUT_BOUND_EXCEEDED")
        return json.loads(f.read_text())
    result=assess(read(args.history),read(args.previous_state),read(args.rotations))
    dest=pathlib.Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],"forks",len(result["forks_retained"]))
if __name__=="__main__":main()
