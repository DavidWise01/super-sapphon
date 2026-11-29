#!/usr/bin/env python3
"""SAPPHON-269: conflicting epoch-11 fork re-entry and epoch-13 retention HOLD.

Source-owned receipts and their cryptographic links are retained verbatim;
a newer signed checkpoint never removes previously conflicting signatures.
This proves no independent custody, and no recovery can be authorized.
"""
import argparse,hashlib,json,pathlib
import sapphon_268_checkpoint_successor_forks as prior
import sapphon_265_graph_snapshot_rollback as graph
import sapphon_266_dual_graph_checkpoint_rollback as continuity

SCHEMA="sapphon-269-fork-reentry-highwater-v1"
MAX_FILE=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()

def assess(snapshot,common,branches,new13,link_11_to_13,chronology,advertised_inventory,
           nonce,stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=graph.ancestry.fork_reader.remote.fetch_https):
    ancestor=prior.assess(snapshot,common,branches,nonce,stages,rotations,
                          attacks,manifest,origin,required_edges,fetcher)
    faults=list(ancestor["faults"])
    receipts={}
    for index,branch in enumerate(ancestor["all_competing_signed_successor_evidence"]):
        entry=branch["full_successor_entry"]
        if type(entry) is not dict or type(entry.get("checkpoint")) is not dict:continue
        env=entry["checkpoint"].get("envelope")
        if type(env) is not dict:continue
        h=digest(env)
        receipts[h]={"label":entry.get("label"),"epoch":11,
                     "signature_qualified":branch["signed_checkpoint_valid"],
                     "parent_qualified":branch["parent_link_qualified_source_owned"],
                     "source_owned_receipt":env,"branch_index":index}
    if len(receipts)!=2:faults.append("BOTH_HISTORICAL_EPOCH11_RECEIPTS_REQUIRED")
    if type(new13) is not dict or set(new13)!={"envelope","key_pin"}:
        faults.append("EPOCH13_CHECKPOINT_SCHEMA_INVALID")
        new13={};new_errors=["EPOCH13_CHECKPOINT_SCHEMA_INVALID"];body=None
    else:
        new_errors,body=graph.verify_checkpoint(new13["envelope"],new13["key_pin"],nonce)
        faults.extend("EPOCH13_"+e for e in new_errors)
    if body is not None and body["checkpoint_epoch"]!=13:
        faults.append("EPOCH13_CHECKPOINT_WRONG_EPOCH")
    new_hash=digest(new13["envelope"]) if type(new13.get("envelope")) is dict else None
    if type(link_11_to_13) is not dict or set(link_11_to_13)!={
           "payload","old_signature_base64","new_signature_base64"}:
        faults.append("EPOCH13_CONTINUITY_SCHEMA_INVALID");p=None
    else:
        p=link_11_to_13["payload"]
        required={"schema","challenge_nonce","old_checkpoint_sha256",
                  "new_checkpoint_sha256","old_signer_pin","new_signer_pin",
                  "old_epoch","new_epoch","source_ancestry_claim"}
        if type(p) is not dict or set(p)!=required or p.get("schema")!=continuity.SCHEMA:
            faults.append("EPOCH13_CONTINUITY_PAYLOAD_INVALID");p=None
    parent_identity=None
    if p is not None:
        parent_identity=p["old_checkpoint_sha256"]
        if parent_identity not in receipts:
            faults.append("EPOCH13_PARENT_EPOCH11_RECEIPT_UNKNOWN")
        if p["new_checkpoint_sha256"]!=new_hash:
            faults.append("EPOCH13_SIGNED_RECEIPT_NOT_BOUND")
        if p["old_epoch"]!=11 or p["new_epoch"]!=13:
            faults.append("EPOCH13_CONTINUITY_NONADVANCING_OR_WRONG_EPOCH")
        if p["challenge_nonce"]!=nonce:
            faults.append("EPOCH13_CONTINUITY_NONCE_MISMATCH")
        branch=next((x for x in branches if type(x) is dict and
                     type(x.get("checkpoint")) is dict and
                     type(x["checkpoint"].get("envelope")) is dict and
                     digest(x["checkpoint"]["envelope"])==parent_identity),None)
        parent=branch["checkpoint"] if branch else None
        if parent is not None:
            if p["old_signer_pin"]!=parent["key_pin"]:
                faults.append("EPOCH13_PARENT_SIGNER_PIN_INVALID")
            if not continuity.signature_valid(parent["envelope"]["public_key_pem"],
                   link_11_to_13["old_signature_base64"],p):
                faults.append("EPOCH13_PARENT_SIGNATURE_INVALID")
        if new13 and p["new_signer_pin"]!=new13["key_pin"]:
            faults.append("EPOCH13_NEW_SIGNER_PIN_INVALID")
        if new13 and not continuity.signature_valid(new13["envelope"]["public_key_pem"],
             link_11_to_13["new_signature_base64"],p):
            faults.append("EPOCH13_SUCCESSOR_SIGNATURE_INVALID")
    parent_link_qualified=bool(p is not None and parent_identity in receipts and
        not any(s.startswith("EPOCH13_") for s in faults))
    # Preserve all observed events, including exact receipt replays; compare
    # advertised latest inventory with the append-only historical witness set.
    events=[];seen=set();replays=[];observed_ids=set()
    all_known=set(receipts)
    if new_hash is not None:all_known.add(new_hash)
    if type(chronology) is not list or not 3<=len(chronology)<=24:
        faults.append("CHRONOLOGY_INVENTORY_INVALID");chronology=[]
    for i,event in enumerate(chronology):
        h=event.get("receipt_sha256") if type(event) is dict else None
        expected_epoch=11 if h in receipts else 13 if h==new_hash else None
        local=[]
        if h not in all_known:local.append("UNKNOWN_SIGNED_RECEIPT_EVENT")
        if type(event) is not dict or event.get("claimed_epoch")!=expected_epoch:
            local.append("EVENT_EPOCH_MISMATCH")
        if h in seen:
            local.append("HISTORICAL_SIGNED_RECEIPT_REENTRY")
            replays.append({"index":i,"receipt_sha256":h})
        if isinstance(h,str):seen.add(h);observed_ids.add(h)
        events.append({"index":i,"event_retained":event,"bound_receipt_sha256":h,
                       "faults":local})
        faults.extend(local)
    if not set(receipts).issubset(observed_ids):
        faults.append("HISTORICAL_SIGNED_FORK_OBSERVATION_MISSING")
    if new_hash not in observed_ids:
        faults.append("EPOCH13_ADVANCEMENT_EVENT_MISSING")
    if not replays:faults.append("HISTORICAL_REENTRY_NOT_DEMONSTRATED")
    if type(advertised_inventory) is not list or any(type(x) is not str for x in advertised_inventory):
        faults.append("ADVERTISED_HISTORY_INVENTORY_INVALID");advertised_inventory=[]
    if len(set(advertised_inventory))!=len(advertised_inventory):
        faults.append("ADVERTISED_HISTORY_DUPLICATE")
    forgotten=sorted(set(receipts)-set(advertised_inventory))
    if forgotten:faults.append("HISTORICAL_EPOCH11_BRANCH_OMITTED_FROM_ADVANCE")
    if new_hash is not None and new_hash not in advertised_inventory:
        faults.append("LATEST_EPOCH13_RECEIPT_OMITTED")
    foreign=sorted(set(advertised_inventory)-all_known)
    if foreign:faults.append("UNKNOWN_ADVERTISED_RECEIPT_INVENTORY")
    latest_comparison=None
    if new13:
        latest_comparison=graph.assess(snapshot,new13["envelope"],new13["key_pin"],nonce,
           stages,rotations,attacks,manifest,origin,required_edges,fetcher)
        if not latest_comparison["retained_checkpoint_qualified_relative_to_source_owned_evidence"]:
            faults.append("EPOCH13_GRAPH_CONTENT_INCONSISTENT")
    if len(ancestor["retained_complete_branch_fork_readbacks"])!=2:
        faults.append("BOTH_EPOCH11_BRANCH_READBACKS_REQUIRED")
    if latest_comparison is not None:
        for stage in latest_comparison["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
            f=stage["full_source_audit"]["complete_remote_fork_readback"]
            if f["complete_branches_verified"]!=2 or len(f["forks_retained"])!=1:
                faults.append("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED")
    out={"schema":SCHEMA,"state":"FORK_REENTRY_LATER_EPOCH_PERMANENT_HOLD",
       "full_competing_epoch11_qualification":ancestor,
       "historical_epoch11_receipt_archive":receipts,
       "epoch13_signed_checkpoint":new13,
       "epoch13_parent_link":link_11_to_13,
       "epoch13_parent_qualified_source_owned_only":parent_link_qualified,
       "all_chronological_signed_receipt_events":events,
       "observed_historical_receipt_replays":replays,
       "later_advertised_retention_inventory":advertised_inventory,
       "omitted_historical_epoch11_branches":forgotten,
       "foreign_advertised_receipts":foreign,
       "latest_complete_source_owned_graph_comparison":latest_comparison,
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
         "SOURCE_OWNED_CHECKPOINT_SIGNS_NOT_INDEPENDENT",
         "HISTORICAL_EPOCH11_EQUIVOCATION_NOT_RESOLVED",
         "EXTERNAL_MONOTONIC_CUSTODY_UNVERIFIED",
         "ORIGINAL_SIGNED_SESSION_FORK_INDEPENDENT_CUSTODY_UNVERIFIED",
         "AUTHENTICATED_UTC_UNVERIFIED"])),
       "independently_authenticated_witnesses":0,
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    p=argparse.ArgumentParser()
    for field in ("snapshot","common","branches","epoch13","link","chronology",
      "inventory","nonce","stages","rotations","attacks","manifest","origin",
      "required-edges","out"):p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    out=assess(read(a.snapshot),read(a.common),read(a.branches),read(a.epoch13),
       read(a.link),read(a.chronology),read(a.inventory),a.nonce,
       read(a.stages),read(a.rotations),read(a.attacks),read(a.manifest),
       a.origin,read(a.required_edges))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    print(out["state"],len(out["omitted_historical_epoch11_branches"]),out["decision"])
if __name__=="__main__":main()
