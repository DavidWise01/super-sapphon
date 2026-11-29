#!/usr/bin/env python3
"""SAPPHON-271: source-owned triple-signature false consensus admission HOLD.

Three valid signatures are not independent custodians. Provenance labels and
claims are preserved but may not self-authenticate. No automatic admission
without independent external control/enrollment evidence, which is absent.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_270_crossfork_false_convergence as previous

SCHEMA="sapphon-271-independent-witness-admission-v1"
MAX_FILE=4*1024*1024
MAX_WITNESSES=24
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def verify(pem,signature,payload):
    try:
        key=load_pem_public_key(pem.encode())
        if not isinstance(key,Ed25519PublicKey):return False
        key.verify(base64.b64decode(signature,validate=True),canon(payload))
        return True
    except (ValueError,TypeError,KeyError,AttributeError):return False
    except Exception:return False

def assess(snapshot,common,branches,successor,links,inventory,witnesses,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=previous.graph.ancestry.fork_reader.remote.fetch_https):
    ancestor=previous.assess(snapshot,common,branches,successor,links,inventory,
       nonce,stages,rotations,attacks,manifest,origin,required_edges,fetcher)
    faults=list(ancestor["faults"])
    if type(witnesses) is not list or len(witnesses)>MAX_WITNESSES:
        faults.append("WITNESS_INVENTORY_BOUNDED");witnesses=[]
    checkpoint_sha=digest(successor["envelope"]) if type(successor) is dict and type(successor.get("envelope")) is dict else None
    observed=[];claimed_ids={};key_groups={};owner_groups={};signatures={}
    required={"schema","challenge_nonce","checkpoint_sha256","claimed_custodian",
              "claimed_owner_root","claimed_independent","claimed_retention_epoch"}
    for i,w in enumerate(witnesses):
        local=[];payload=None;signature_valid=False;pin=None
        if type(w) is not dict or set(w)!={"payload","public_key_pem","key_pin","signature_base64","self_declared_provenance"}:
            local.append("WITNESS_ENVELOPE_SCHEMA_INVALID")
        else:
            payload=w["payload"]
            if type(payload) is not dict or set(payload)!=required or payload.get("schema")!=SCHEMA:
                local.append("WITNESS_CLAIM_SCHEMA_INVALID")
            else:
                if payload["challenge_nonce"]!=nonce:local.append("WITNESS_NONCE_NOT_BOUND")
                if payload["checkpoint_sha256"]!=checkpoint_sha:local.append("WITNESS_CHECKPOINT_NOT_BOUND")
                if type(payload["claimed_retention_epoch"]) is not int or payload["claimed_retention_epoch"]!=13:
                    local.append("WITNESS_EPOCH_NOT_BOUND")
                if type(payload["claimed_custodian"]) is not str or not payload["claimed_custodian"]:
                    local.append("WITNESS_IDENTITY_INVALID")
                if type(payload["claimed_owner_root"]) is not str or not payload["claimed_owner_root"]:
                    local.append("WITNESS_OWNER_ROOT_INVALID")
                if type(payload["claimed_independent"]) is not bool:
                    local.append("WITNESS_INDEPENDENCE_DECLARATION_INVALID")
            pem=w["public_key_pem"]
            if type(pem) is not str or hashlib.sha256(pem.encode()).hexdigest()!=w["key_pin"]:
                local.append("WITNESS_KEY_PIN_MISMATCH")
            else:pin=w["key_pin"]
            signature_valid=type(payload) is dict and type(pem) is str and verify(pem,w["signature_base64"],payload)
            if not signature_valid:local.append("WITNESS_SIGNATURE_INVALID")
            custodian=payload.get("claimed_custodian") if type(payload) is dict else None
            owner=payload.get("claimed_owner_root") if type(payload) is dict else None
            if type(custodian) is str:claimed_ids.setdefault(custodian,[]).append(i)
            if pin is not None:key_groups.setdefault(pin,[]).append(i)
            if type(owner) is str:owner_groups.setdefault(owner,[]).append(i)
            if signature_valid:
                sig_key=(pin,w["signature_base64"],digest(payload))
                signatures.setdefault(sig_key,[]).append(i)
            # Self-authored provenance cannot satisfy an independently issued
            # enrollment or evidence of custodian control over retained bytes.
            if w["self_declared_provenance"] is not None:
                local.append("SELF_DECLARED_PROVENANCE_NOT_INDEPENDENT")
        observed.append({"index":i,"full_signed_witness_claim":w,
             "signature_valid":signature_valid,
             "claimed_source_root":payload.get("claimed_owner_root") if type(payload) is dict else None,
             "independently_authenticated":False,
             "admitted_independent_witness":False,"faults":sorted(set(local))})
        faults.extend(local)
    if len(witnesses)<3:faults.append("THREE_SIGNED_WITNESSES_REQUIRED")
    if sum(int(x["signature_valid"]) for x in observed)<3:
        faults.append("THREE_VALID_SIGNATURES_REQUIRED")
    if any(len(v)>1 for v in claimed_ids.values()):faults.append("DUPLICATE_CUSTODIAN_IDENTITY")
    if any(len(v)>1 for v in key_groups.values()):faults.append("REUSED_SIGNING_KEY")
    if any(len(v)>1 for v in signatures.values()):faults.append("REPLAYED_SIGNED_WITNESS_CLAIM")
    if any(len(v)>1 for v in owner_groups.values()):faults.append("COMMON_DECLARED_OWNER_ROOT")
    if any(type(w) is dict and type(w.get("payload")) is dict and
           w["payload"].get("claimed_independent") is True for w in witnesses):
        faults.append("CLAIMED_INDEPENDENCE_NOT_EXTERNAL_AUTHENTICATION")
    faults.append("INDEPENDENT_WITNESS_ENROLLMENT_NOT_PRESENT")
    faults.append("EXTERNAL_CUSTODIAN_RETENTION_PROOF_NOT_PRESENT")
    if "HISTORICAL_SIGNED_EQUIVOCATION_SURVIVES_CONVERGENCE" in ancestor["faults"]:
        faults.append("PERMANENT_SIGNED_EQUIVOCATION_BLOCKS_CONSENSUS")
    if len(ancestor["complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"])!=2:
        faults.append("BOTH_COMPLETE_SYNTHETIC_FORKS_REQUIRED")
    for stage in ancestor["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=stage["full_source_audit"]["complete_remote_fork_readback"]
        if f["complete_branches_verified"]!=2 or len(f["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_SYNTHETIC_FORKS_REQUIRED")
    result={"schema":SCHEMA,"state":"FALSE_THREE_WITNESS_CONSENSUS_ADMISSION_HOLD",
       "complete_historical_false_convergence_evidence":ancestor,
       "all_signed_witness_claims_retained":observed,
       "claimed_owner_groups":owner_groups,
       "claimed_custodian_identity_groups":claimed_ids,
       "signing_key_pin_groups":key_groups,
       "cryptographically_valid_source_owned_signatures":sum(int(x["signature_valid"]) for x in observed),
       "independently_authenticated_witnesses":0,
       "independent_admission_gate":"DENY",
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
         "INDEPENDENT_WITNESS_CUSTODY_UNVERIFIED",
         "EXTERNAL_KEY_ENROLLMENT_AND_CONTROL_UNVERIFIED",
         "DURABLE_EXTERNAL_HIGHWATER_UNVERIFIED",
         "AUTHENTICATED_UTC_UNVERIFIED"])),
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for f in ("snapshot","common","branches","successor","links","inventory","witnesses",
        "nonce","stages","rotations","attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+f,required=True)
    a=p.parse_args()
    def read(file):
        path=pathlib.Path(file)
        if path.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(path.read_text())
    result=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.successor),
       read(a.links),read(a.inventory),read(a.witnesses),a.nonce,
       read(a.stages),read(a.rotations),read(a.attacks),read(a.manifest),
       a.origin,read(a.required_edges))
    path=pathlib.Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],result["cryptographically_valid_source_owned_signatures"],
          result["independently_authenticated_witnesses"],result["decision"])
if __name__=="__main__":main()
