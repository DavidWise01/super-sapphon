#!/usr/bin/env python3
"""SAPPHON-259: identity/key/epoch rotation must not erase signed equivocation.

Source-owned declarations are locally checked cryptographic lineage claims,
not independently enrolled custody or trust roots. Recovery always HOLD.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import sapphon_255_partition_highwater as base
import sapphon_241_full_fork_readback as forks

SCHEMA="sapphon-259-custody-rotation-v1"
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def verify(pem,signature,payload):
    try:
        key=load_pem_public_key(pem.encode())
        if not isinstance(key,Ed25519PublicKey):return False
        key.verify(base64.b64decode(signature,validate=True),canon(payload))
        return True
    except Exception:return False

def verify_rotation(declaration,known,seen):
    errors=[]
    if type(declaration) is not dict or set(declaration)!={"payload","old_public_key_pem","new_public_key_pem","old_signature_base64","new_signature_base64"}:
        return ["ROTATION_SCHEMA_INVALID"],None
    p=declaration["payload"]
    fields={"schema","old_custodian_id","new_custodian_id","old_receipt_sha256",
            "new_receipt_sha256","new_escrow_epoch","source_ancestry_root"}
    if type(p) is not dict or set(p)!=fields or p.get("schema")!=SCHEMA:
        return ["ROTATION_PAYLOAD_INVALID"],None
    if any(type(p.get(x)) is not str or not p[x] for x in
           ("old_custodian_id","new_custodian_id","source_ancestry_root")):
        errors.append("ROTATION_ID_INVALID")
    if any(not forks.hex64(p.get(x)) for x in ("old_receipt_sha256","new_receipt_sha256")):
        errors.append("ROTATION_DIGEST_INVALID")
    if type(p["new_escrow_epoch"]) is not int or p["new_escrow_epoch"]<0:
        errors.append("ROTATION_EPOCH_INVALID")
    if not verify(declaration["old_public_key_pem"],declaration["old_signature_base64"],p):
        errors.append("OLD_SIGNER_ROTATION_SIGNATURE_INVALID")
    if not verify(declaration["new_public_key_pem"],declaration["new_signature_base64"],p):
        errors.append("NEW_SIGNER_ROTATION_SIGNATURE_INVALID")
    old=known.get(p["old_custodian_id"]);new=known.get(p["new_custodian_id"])
    if old is None or new is None:
        errors.append("ROTATION_ENDPOINT_RECEIPT_MISSING")
    else:
        if old["receipt_sha256"]!=p["old_receipt_sha256"] or new["receipt_sha256"]!=p["new_receipt_sha256"]:
            errors.append("ROTATION_RECEIPT_BINDING_INVALID")
        if old["public_key_pem"]!=declaration["old_public_key_pem"] or new["public_key_pem"]!=declaration["new_public_key_pem"]:
            errors.append("ROTATION_KEY_ANCESTRY_MISMATCH")
        if new["escrow_epoch"]!=p["new_escrow_epoch"] or new["escrow_epoch"]<=old["escrow_epoch"]:
            errors.append("ROTATION_EPOCH_NOT_ADVANCED")
        if old["source_root"]!=new["source_root"] or new["source_root"]!=p["source_ancestry_root"]:
            errors.append("ROTATION_ANCESTRY_ROOT_CHANGED")
    tag=(p["old_custodian_id"],p["new_custodian_id"])
    if tag in seen:errors.append("ROTATION_DECLARATION_REPLAY")
    seen.add(tag)
    return sorted(set(errors)),p

def assess(stages,rotation_declarations,challenge_nonce,manifest,fetcher=forks.remote.fetch_https):
    problems=[];stage_evidence=[];known={};historic={};conflicts={};seen_rotations=set()
    if type(stages) is not list or not 2<=len(stages)<=16:
        problems.append("STAGES_INVALID");stages=[]
    if type(rotation_declarations) is not list or len(rotation_declarations)>16:
        problems.append("ROTATION_INVENTORY_INVALID");rotation_declarations=[]
    for index,stage in enumerate(stages):
        a=base.assess(stage,challenge_nonce,manifest,fetcher)
        issues=list(a["faults"])
        for obs in stage:
            if type(obs) is not dict or obs.get("status")!="AVAILABLE":continue
            ident=obs.get("custodian_id")
            for c in a["valid_source_owned_signed_claims"]:
                if c["id"]!=ident:continue
                old=known.get(ident)
                if old is not None and c["row_count"]<old["row_count"]:
                    issues.append("CLAIMED_HIGHWATER_ROLLBACK")
                k=(ident,c["escrow_epoch"],c["row_count"])
                state=(c["head"],c["ledger_digest"])
                historic.setdefault(k,{}).setdefault(state,[]).append({
                    "stage":index,"receipt_sha256":c["receipt_sha256"]})
                if len(historic[k])>1:
                    conflicts[k]=True
                    issues.append("HISTORICAL_SIGNED_EQUIVOCATION")
                known[ident]={**c,"public_key_pem":obs["receipt"]["public_key_pem"]}
        if a["complete_remote_fork_readback"]["complete_branches_verified"]!=2 or len(a["complete_remote_fork_readback"]["forks_retained"])!=1:
            issues.append("TWO_COMPLETE_FORK_HISTORIES_REQUIRED")
        stage_evidence.append({"stage":index,"all_observations":stage,
           "full_source_audit":a,"faults":sorted(set(issues))})
        problems.extend(issues)
    rotations=[];lineage={}
    for d in rotation_declarations:
        faults,payload=verify_rotation(d,known,seen_rotations)
        rotations.append({"declaration_retained":d,"faults":faults,"signature_pair_valid":not faults})
        problems.extend(faults)
        if payload is not None and not faults:
            lineage[payload["new_custodian_id"]]=payload["old_custodian_id"]
    # Connected components share the same ancestry for historical taint.
    def ancestry(ident):
        seen=set()
        while ident in lineage and ident not in seen:
            seen.add(ident);ident=lineage[ident]
        return ident
    root_conflicts={}
    for (ident,epoch,height),states in historic.items():
        if len(states)>1:
            root_conflicts.setdefault(ancestry(ident),[]).append({
                "historical_custodian_id":ident,"escrow_epoch":epoch,"row_count":height,
                "distinct_signed_states":[{"head":s[0],"ledger_digest":s[1],
                                            "observations":v} for s,v in states.items()]})
    successor_taint={ident:bool(root_conflicts.get(ancestry(ident))) for ident in known}
    if any(successor_taint.values()):problems.append("HISTORICAL_CONTRADICTION_SURVIVES_ROTATION")
    if rotation_declarations and not lineage:problems.append("NO_QUALIFIED_ROTATION_LINK")
    out={"schema":SCHEMA,"state":"ROTATED_CUSTODIAN_PERMANENT_EQUIVOCATION_HOLD",
      "all_stage_evidence":stage_evidence,"all_rotation_declarations":rotations,
      "source_owned_rotation_lineage":lineage,
      "historical_equivocation_by_ancestry":root_conflicts,
      "successor_historical_taint":successor_taint,
      "all_known_signed_custodians":known,
      "faults":sorted(set(problems)),
      "blockers":sorted(set(problems+[
          "ROTATION_KEYS_AND_ENROLLMENT_SOURCE_OWNED",
          "CUSTODIAN_CONTROL_NOT_EXTERNALLY_AUTHENTICATED",
          "INDEPENDENT_DURABLE_HISTORY_NOT_ATTESTED",
          "ORIGINAL_SIGNED_FORK_CUSTODY_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out
def main():
    p=argparse.ArgumentParser()
    for n in ("stages","rotations","nonce","manifest","out"):p.add_argument("--"+n,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    result=assess(read(a.stages),read(a.rotations),a.nonce,read(a.manifest))
    path=pathlib.Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],len(result["historical_equivocation_by_ancestry"]),result["decision"])
if __name__=="__main__":main()
