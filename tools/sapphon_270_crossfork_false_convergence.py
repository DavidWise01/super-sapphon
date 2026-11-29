#!/usr/bin/env python3
"""SAPPHON-270: false epoch-13 convergence of contradictory epoch-11 forks.

Only source-owned synthetic keys are checked. Both independently formatted
parent continuity signatures can be valid while the ancestral checkpoint
contradiction remains permanent. No winner, witness promotion or recovery.
"""
import argparse,hashlib,json,pathlib
import sapphon_268_checkpoint_successor_forks as forks
import sapphon_265_graph_snapshot_rollback as graph
import sapphon_266_dual_graph_checkpoint_rollback as continuity

SCHEMA="sapphon-270-cross-fork-false-reconciliation-v1"
MAX_FILE=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def assess(snapshot,common,branches,successor,links,advertised_inventory,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=graph.ancestry.fork_reader.remote.fetch_https):
    old=forks.assess(snapshot,common,branches,nonce,stages,rotations,attacks,
                     manifest,origin,required_edges,fetcher)
    faults=list(old["faults"])
    retained={}
    for item in old["all_competing_signed_successor_evidence"]:
        e=item["full_successor_entry"]
        if type(e) is not dict or type(e.get("checkpoint")) is not dict:continue
        checkpoint=e["checkpoint"]
        if type(checkpoint.get("envelope")) is not dict:continue
        sha=digest(checkpoint["envelope"])
        retained[sha]={"label":e.get("label"),"checkpoint":checkpoint,
                       "signed":item["signed_checkpoint_valid"],
                       "parent_link_qualified":item["parent_link_qualified_source_owned"],
                       "full_historical_evidence":item}
    if len(retained)!=2:faults.append("TWO_ORIGINAL_EPOCH11_BRANCHES_REQUIRED")
    if type(successor) is not dict or set(successor)!={"envelope","key_pin"}:
        faults.append("EPOCH13_ENVELOPE_INVALID");successor={}
    if successor:
        err,payload=graph.verify_checkpoint(successor["envelope"],successor["key_pin"],nonce)
        faults.extend("EPOCH13_"+x for x in err)
        if payload is not None and payload["checkpoint_epoch"]!=13:
            faults.append("EPOCH13_WRONG_EPOCH")
        successor_sha=digest(successor["envelope"])
    else:successor_sha=None
    link_records=[];qualified_parents=set();seen=set()
    if type(links) is not list or len(links)>8:
        faults.append("LINK_INVENTORY_INVALID");links=[]
    required={"schema","challenge_nonce","old_checkpoint_sha256","new_checkpoint_sha256",
              "old_signer_pin","new_signer_pin","old_epoch","new_epoch","source_ancestry_claim"}
    for index,link in enumerate(links):
        local=[]
        p=link.get("payload") if type(link) is dict else None
        old_sha=p.get("old_checkpoint_sha256") if type(p) is dict else None
        if type(link) is not dict or set(link)!={"payload","old_signature_base64","new_signature_base64"} or type(p) is not dict or set(p)!=required or p.get("schema")!=continuity.SCHEMA:
            local.append("CONTINUITY_SCHEMA_INVALID")
        else:
            if old_sha not in retained:local.append("UNRECOGNIZED_EPOCH11_PARENT")
            if p["old_epoch"]!=11 or p["new_epoch"]!=13:
                local.append("INCORRECT_CONVERGENCE_EPOCH")
            if p["challenge_nonce"]!=nonce:local.append("CONVERGENCE_NONCE_MISMATCH")
            if p["new_checkpoint_sha256"]!=successor_sha or not successor or p["new_signer_pin"]!=successor["key_pin"]:
                local.append("CONVERGENCE_SUCCESSOR_RECEIPT_SUBSTITUTED")
            parent=retained.get(old_sha)
            if parent is not None:
                previous=parent["checkpoint"]
                if p["old_signer_pin"]!=previous["key_pin"]:
                    local.append("CONVERGENCE_PARENT_SIGNER_PIN_MISMATCH")
                if not continuity.signature_valid(previous["envelope"]["public_key_pem"],
                    link["old_signature_base64"],p):
                    local.append("CONVERGENCE_PARENT_SIGNATURE_INVALID")
                if not parent["signed"] or not parent["parent_link_qualified"]:
                    local.append("CONVERGENCE_PARENT_UNQUALIFIED")
            if successor and not continuity.signature_valid(successor["envelope"]["public_key_pem"],
                 link["new_signature_base64"],p):
                local.append("CONVERGENCE_SUCCESSOR_SIGNATURE_INVALID")
            if old_sha in seen:local.append("CONVERGENCE_PARENT_LINK_REPLAY")
            if not local:qualified_parents.add(old_sha)
            seen.add(old_sha)
        link_records.append({"index":index,"full_dual_signed_link":link,
             "parent_receipt_sha256":old_sha,"source_owned_signature_qualified":not local,
             "faults":sorted(set(local))})
        faults.extend(local)
    if len(qualified_parents)!=2 or set(retained)!=qualified_parents:
        faults.append("BOTH_EPOCH11_PARENT_LINKS_REQUIRED")
    if type(advertised_inventory) is not list or any(type(x) is not str for x in advertised_inventory):
        faults.append("ADVERTISED_INVENTORY_INVALID");advertised_inventory=[]
    if len(advertised_inventory)!=len(set(advertised_inventory)):
        faults.append("ADVERTISED_INVENTORY_DUPLICATE")
    forgotten=sorted(set(retained)-set(advertised_inventory))
    if forgotten:faults.append("SIGNED_EPOCH11_HISTORY_OMITTED_AT_CONVERGENCE")
    if successor_sha not in advertised_inventory:
        faults.append("EPOCH13_RECEIPT_OMITTED")
    if set(advertised_inventory)-set(retained)-{successor_sha}:
        faults.append("UNKNOWN_ADVERTISED_RETENTION_ENTRY")
    mismatch=None
    if successor:
        mismatch=graph.assess(snapshot,successor["envelope"],successor["key_pin"],
            nonce,stages,rotations,attacks,manifest,origin,required_edges,fetcher)
        if not mismatch["retained_checkpoint_qualified_relative_to_source_owned_evidence"]:
            faults.append("EPOCH13_ANCESTRY_INCONSISTENT")
    if len(old["retained_complete_branch_fork_readbacks"])!=2:
        faults.append("BOTH_HISTORICAL_BRANCH_REMOTE_READBACKS_REQUIRED")
    if mismatch:
        for stage in mismatch["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
            f=stage["full_source_audit"]["complete_remote_fork_readback"]
            if f["complete_branches_verified"]!=2 or len(f["forks_retained"])!=1:
                faults.append("BOTH_COMPLETE_SYNTHETIC_FORKS_REQUIRED")
    if "SAME_EPOCH_SIGNED_GRAPH_EQUIVOCATION" in old["faults"]:
        faults.append("HISTORICAL_SIGNED_EQUIVOCATION_SURVIVES_CONVERGENCE")
    if len(qualified_parents)==2:
        faults.append("DUAL_SIGNATURES_NOT_RECONCILIATION_AUTHORITY")
    r={"schema":SCHEMA,"state":"FALSE_CONVERGENCE_PERMANENT_EQUIVOCATION_HOLD",
       "complete_competing_predecessor_archive":old,
       "signed_epoch11_receipt_archive":retained,
       "signed_epoch13_proposed_convergence":successor,
       "all_epoch11_to_epoch13_link_evidence":link_records,
       "qualified_source_owned_parent_receipts":sorted(qualified_parents),
       "later_advertised_retention_inventory":advertised_inventory,
       "omitted_historical_epoch11_receipts":forgotten,
       "source_owned_graph_comparison_at_epoch13":mismatch,
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
         "ALL_SIGNERS_SOURCE_OWNED_NOT_INDEPENDENT",
         "HISTORICAL_EQUIVOCATION_UNRESOLVED",
         "EXTERNAL_MONOTONIC_HIGHWATER_NOT_AUTHENTICATED",
         "ORIGINAL_SIGNED_FORK_HISTORY_EXTERNAL_CUSTODY_UNVERIFIED",
         "AUTHENTICATED_UTC_UNVERIFIED"])),
       "independently_authenticated_witnesses":0,
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    r["evidence_sha256"]=digest(r)
    return r
def main():
    p=argparse.ArgumentParser()
    for f in ("snapshot","common","branches","successor","links","inventory","nonce",
              "stages","rotations","attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+f,required=True)
    a=p.parse_args()
    def read(file):
        path=pathlib.Path(file)
        if path.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(path.read_text())
    r=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.successor),
             read(a.links),read(a.inventory),a.nonce,read(a.stages),read(a.rotations),
             read(a.attacks),read(a.manifest),a.origin,read(a.required_edges))
    target=pathlib.Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],len(r["qualified_source_owned_parent_receipts"]),r["decision"])
if __name__=="__main__":main()
