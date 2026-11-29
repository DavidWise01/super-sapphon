#!/usr/bin/env python3
"""SAPPHON-268: conflicting signed epoch-11 successor checkpoint forensics.

Both successor receipts and both dual-signed parent links are preserved as
source-owned claimed evidence. Cryptographic signature validity is NOT graph
consistency, independence, branch reconciliation, or recovery authority.
"""
import argparse,hashlib,json,pathlib
import sapphon_267_three_checkpoint_chain as chain
import sapphon_265_graph_snapshot_rollback as graph
import sapphon_266_dual_graph_checkpoint_rollback as continuity

SCHEMA="sapphon-268-conflicting-checkpoint-successors-v1"
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()

def assess(snapshot,common_checkpoints,successors,nonce,stages,rotations,attacks,
           manifest,origin,required_edges,fetcher=graph.ancestry.fork_reader.remote.fetch_https):
    faults=[];branch_evidence=[]
    if type(common_checkpoints) is not list or len(common_checkpoints)!=2:
        faults.append("COMMON_CHECKPOINT_INVENTORY_INVALID");common_checkpoints=[]
    if type(successors) is not list or len(successors)!=2:
        faults.append("TWO_SUCCESSOR_BRANCHES_REQUIRED");successors=[]
    signed_common=[]
    for index,item in enumerate(common_checkpoints):
        if type(item) is not dict or set(item)!={"envelope","key_pin"}:
            faults.append("COMMON_CHECKPOINT_SCHEMA_INVALID");continue
        e,p=graph.verify_checkpoint(item["envelope"],item["key_pin"],nonce)
        if e:faults.extend("COMMON_"+x for x in e)
        if p is not None:signed_common.append({"epoch":p["checkpoint_epoch"],
           "receipt_sha256":digest(item["envelope"]),"signature_valid":not e})
    if len(signed_common)!=2 or [x["epoch"] for x in signed_common]!=[7,9]:
        faults.append("COMMON_7_9_HISTORY_NOT_VERIFIED")
    parent_hash=digest(common_checkpoints[1]["envelope"]) if len(common_checkpoints)==2 and type(common_checkpoints[1]) is dict and type(common_checkpoints[1].get("envelope")) is dict else None
    parent_key=common_checkpoints[1].get("key_pin") if len(common_checkpoints)==2 and type(common_checkpoints[1]) is dict else None
    claims={}
    for index,entry in enumerate(successors):
        local=[];signature_ok=False;link_ok=False;claim=None;source=None
        if type(entry) is not dict or set(entry) not in ({"checkpoint","parent_link","label"},{"checkpoint","parent_link","label","common_link"}):
            local.append("SUCCESSOR_ENTRY_SCHEMA_INVALID")
        else:
            label=entry["label"];item=entry["checkpoint"];link=entry["parent_link"]
            if type(label) is not str or not label:
                local.append("SUCCESSOR_LABEL_INVALID")
            if type(item) is not dict or set(item)!={"envelope","key_pin"}:
                local.append("SUCCESSOR_CHECKPOINT_SCHEMA_INVALID")
            else:
                e,claim=graph.verify_checkpoint(item["envelope"],item["key_pin"],nonce)
                local.extend(e);signature_ok=not e
                if claim is not None:
                    if claim["checkpoint_epoch"]!=11:local.append("SUCCESSOR_EPOCH_NOT_11")
                    if claim["challenge_nonce"]!=nonce:local.append("SUCCESSOR_NONCE_CHANGED")
                    key=(claim["checkpoint_epoch"],claim["claimed_custodian"])
                    claims.setdefault(key,set()).add(digest(claim))
            if type(link) is not dict or set(link)!={"payload","old_signature_base64","new_signature_base64"}:
                local.append("SUCCESSOR_PARENT_LINK_INVALID")
            else:
                p=link["payload"]
                if type(p) is not dict or p.get("schema")!=continuity.SCHEMA:
                    local.append("SUCCESSOR_PARENT_LINK_PAYLOAD_INVALID")
                else:
                    if p.get("old_epoch")!=9 or p.get("new_epoch")!=11:
                        local.append("SUCCESSOR_PARENT_EPOCH_MISMATCH")
                    if p.get("old_checkpoint_sha256")!=parent_hash:
                        local.append("DIFFERENT_PARENT_CHECKPOINT")
                    if p.get("old_signer_pin")!=parent_key:
                        local.append("PARENT_SIGNER_PIN_MISMATCH")
                    if p.get("new_checkpoint_sha256")!=digest(item["envelope"]) or p.get("new_signer_pin")!=item["key_pin"]:
                        local.append("SUCCESSOR_RECEIPT_BINDING_INVALID")
                    if p.get("challenge_nonce")!=nonce:local.append("SUCCESSOR_LINK_NONCE_MISMATCH")
                    if len(common_checkpoints)==2:
                        if not continuity.signature_valid(common_checkpoints[1]["envelope"].get("public_key_pem",""),
                              link["old_signature_base64"],p):
                            local.append("PARENT_ROTATION_SIGNATURE_INVALID")
                    if type(item) is dict and type(item.get("envelope")) is dict:
                        if not continuity.signature_valid(item["envelope"].get("public_key_pem",""),
                             link["new_signature_base64"],p):
                            local.append("SUCCESSOR_ROTATION_SIGNATURE_INVALID")
                    link_ok=not any(x in local for x in (
                       "SUCCESSOR_PARENT_EPOCH_MISMATCH","DIFFERENT_PARENT_CHECKPOINT",
                       "PARENT_SIGNER_PIN_MISMATCH","SUCCESSOR_RECEIPT_BINDING_INVALID",
                       "SUCCESSOR_LINK_NONCE_MISMATCH","PARENT_ROTATION_SIGNATURE_INVALID",
                       "SUCCESSOR_ROTATION_SIGNATURE_INVALID"))
            # Reconstruct each branch independently, keeping complete source
            # readback for both; an inconsistent but signed branch is evidence.
            if len(common_checkpoints)==2 and type(item) is dict and set(item)=={"envelope","key_pin"} and type(link) is dict:
                source=chain.assess(snapshot,common_checkpoints+[item],
                   [entry.get("common_link"),link] if "common_link" in entry else [],
                   [7,9,11],nonce,stages,rotations,attacks,manifest,origin,
                   required_edges,fetcher)
            if signature_ok and link_ok:
                local.append("SOURCE_OWNED_SIGNED_SUCCESSOR_OBSERVED")
        branch_evidence.append({"index":index,"full_successor_entry":entry,
               "signed_checkpoint_valid":signature_ok,
               "parent_link_qualified_source_owned":link_ok,
               "claimed_checkpoint":claim,
               "branch_comparison":source,
               "faults":sorted(set(local))})
        faults.extend(local)
    receipts=[b["full_successor_entry"].get("checkpoint",{}).get("envelope")
              for b in branch_evidence if type(b["full_successor_entry"]) is dict]
    distinct_receipts={digest(r) for r in receipts if type(r) is dict}
    if len(distinct_receipts)!=2:faults.append("DISTINCT_SIGNED_SUCCESSOR_RECEIPTS_REQUIRED")
    if len(branch_evidence)==2 and all(b["signed_checkpoint_valid"] and b["parent_link_qualified_source_owned"] for b in branch_evidence):
        faults.append("TWO_SIGNED_COMPETING_SUCCESSORS_RETAINED")
        left=branch_evidence[0]["claimed_checkpoint"]
        right=branch_evidence[1]["claimed_checkpoint"]
        if left is not None and right is not None and (
              left["ancestry_digest"],left["conflict_digest"],left["receipt_inventory_digest"],
              left["fork_digest_inventory"])!=(
              right["ancestry_digest"],right["conflict_digest"],right["receipt_inventory_digest"],
              right["fork_digest_inventory"]):
            faults.append("SAME_EPOCH_SIGNED_GRAPH_EQUIVOCATION")
    # Preserve both remote fork histories even if both successors claim
    # matching root state, and even if an epoch 11 branch is inconsistent.
    readbacks=[]
    for b in branch_evidence:
        if b["branch_comparison"] is not None:
            cmp=b["branch_comparison"]["full_latest_checkpoint_graph_comparison"]
            if cmp is not None:
                for stage in cmp["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
                    fork=stage["full_source_audit"]["complete_remote_fork_readback"]
                    if fork["complete_branches_verified"]!=2 or len(fork["forks_retained"])!=1:
                        faults.append("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED")
                readbacks.append({"branch":b["index"],"last_source_owned_fork_readback":
                    cmp["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"][-1]["full_source_audit"]["complete_remote_fork_readback"]})
    if len(readbacks)!=2:faults.append("TWO_BRANCHES_FULL_FORK_READBACK_REQUIRED")
    result={"schema":SCHEMA,"state":"CONFLICTING_EPOCH11_SIGNED_CHECKPOINT_BRANCH_HOLD",
       "common_signed_7_9_history":common_checkpoints,
       "common_checkpoint_inventory":signed_common,
       "all_competing_signed_successor_evidence":branch_evidence,
       "retained_complete_branch_fork_readbacks":readbacks,
       "faults":sorted(set(faults)),
       "blockers":sorted(set(faults+[
         "SOURCE_OWNED_SUCCESSOR_SIGNERS_NOT_INDEPENDENT",
         "COMPETING_SIGNED_EPOCH11_STATES_NOT_RECONCILED",
         "EXTERNAL_DURABLE_EPOCH_HIGHWATER_UNVERIFIED",
         "ORIGINAL_SIGNED_SESSION_FORK_INDEPENDENT_CUSTODY_UNVERIFIED",
         "AUTHENTICATED_UTC_UNVERIFIED"])),
       "independently_authenticated_witnesses":0,
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for field in ("snapshot","common-checkpoints","successors","nonce","stages",
       "rotations","attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(file):
        f=pathlib.Path(file)
        if f.stat().st_size>MAX_INPUT:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.snapshot),read(a.common_checkpoints),read(a.successors),a.nonce,
       read(a.stages),read(a.rotations),read(a.attacks),read(a.manifest),a.origin,
       read(a.required_edges))
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],len(r["all_competing_signed_successor_evidence"]),r["decision"])
if __name__=="__main__":main()
