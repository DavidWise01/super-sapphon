#!/usr/bin/env python3
"""SAPPHON-261: branching dual-signed custodian rotations and custody HOLD.

Preserves every competing child of the same predecessor. Locally valid signed
rotation proves correspondence to owner-supplied keys, NOT independent custody.
Historical equivocation is inherited through all valid paths. No fork winner.
"""
import argparse,hashlib,json,pathlib
import sapphon_259_rotation_ancestry as previous
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-261-branching-custodian-rotation-v1"
MAX_FILE=4*1024*1024
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()

def assess(stages,rotations,nonce,manifest,expected_origin=None,
           fetcher=fork_reader.remote.fetch_https):
    earlier=previous.assess(stages,rotations,nonce,manifest,fetcher)
    faults=list(earlier["faults"])
    edges=[];children={};all_claimed={};qualified={}
    for item in earlier["all_rotation_declarations"]:
        decl=item.get("declaration_retained")
        payload=decl.get("payload") if type(decl) is dict else None
        if type(payload) is not dict:continue
        origin=payload.get("old_custodian_id");dest=payload.get("new_custodian_id")
        if type(origin) is not str or type(dest) is not str:continue
        record={"parent":origin,"successor":dest,
                "qualification_faults":item["faults"],
                "dual_signature_qualified":item["signature_pair_valid"],
                "declaration":decl}
        edges.append(record)
        all_claimed.setdefault(origin,[]).append(record)
        if item["signature_pair_valid"]:
            children.setdefault(origin,[]).append(dest)
            qualified[dest]=origin
    for origin,items in all_claimed.items():
        destinations=[e["successor"] for e in items]
        if len(destinations)!=len(set(destinations)):
            faults.append("REPLAYED_OR_DUPLICATED_ROTATION_EDGE")
        if len(set(destinations))>1:
            faults.append("COMPETING_ROTATION_SUCCESSORS_PRESERVED")
    if type(expected_origin) is not str or not expected_origin:
        faults.append("EXPECTED_ORIGIN_INVALID")
        expected_origin=None
    branch_ids=sorted(set(children.get(expected_origin,[]))) if expected_origin else []
    if len(branch_ids)<2:faults.append("TWO_QUALIFIED_SUCCESSORS_REQUIRED")
    if any(child==expected_origin for child in branch_ids):
        faults.append("SELF_ROTATION_NOT_A_NEW_SUCCESSOR")
    if expected_origin is not None:
        original=earlier["historical_equivocation_by_ancestry"].get(expected_origin,[])
    else:original=[]
    if not original:faults.append("ANCESTRAL_EQUIVOCATION_MISSING")
    # A key rotation can connect source ownership only. It cannot merge
    # conflicting successors or turn descendants into independent witnesses.
    signed_successors=earlier["all_known_signed_custodians"]
    successors={}
    for name in branch_ids:
        observed=signed_successors.get(name)
        if observed is None:
            faults.append("SIGNED_SUCCESSOR_RECEIPT_MISSING")
            continue
        successors[name]={"receipt_sha256":observed["receipt_sha256"],
                          "escrow_epoch":observed["escrow_epoch"],
                          "row_count":observed["row_count"],
                          "ledger_digest":observed["ledger_digest"],
                          "head":observed["head"],
                          "source_root":observed["source_root"],
                          "inherits_ancestral_equivocation":bool(original)}
    if len({x["receipt_sha256"] for x in successors.values()})!=len(successors):
        faults.append("DUPLICATE_SUCCESSOR_RECEIPT")
    if len({(x["head"],x["ledger_digest"]) for x in successors.values()})>1:
        faults.append("COMPETING_SIGNED_SUCCESSOR_STATES")
    if original:
        for item in successors.values():
            if not item["inherits_ancestral_equivocation"]:
                faults.append("ANCIENT_EQUIVOCATION_WASHED_OUT")
    for stage in earlier["all_stage_evidence"]:
        forks=stage["full_source_audit"]["complete_remote_fork_readback"]
        if forks["complete_branches_verified"]!=2 or len(forks["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED")
    result={"schema":SCHEMA,"state":"BRANCHING_CUSTODIAN_ROTATION_NONDESTRUCTIVE_HOLD",
        "original_qualification_retained":earlier,
        "all_signed_rotation_edges":edges,
        "all_parent_child_claims":all_claimed,
        "qualified_source_owned_rotation_graph":children,
        "expected_origin":expected_origin,
        "competing_successor_receipts_retained":successors,
        "inherited_historical_equivocation":original,
        "faults":sorted(set(faults)),
        "blockers":sorted(set(faults+[
          "SOURCE_OWNED_ROTATION_KEYS_NOT_INDEPENDENT",
          "OUT_OF_BAND_CUSTODIAN_PROVENANCE_NOT_VERIFIED",
          "FORK_WINNER_SELECTION_NOT_AUTHORIZED",
          "EXTERNAL_DURABLE_HIGHWATER_UNVERIFIED",
          "ORIGINAL_SIGNED_HISTORY_INDEPENDENT_CUSTODY_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for k in ("stages","rotations","nonce","manifest","origin","out"):
        p.add_argument("--"+k,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_SIZE_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.stages),read(a.rotations),a.nonce,read(a.manifest),a.origin)
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],len(r["competing_successor_receipts_retained"]),r["decision"])
if __name__=="__main__":main()
