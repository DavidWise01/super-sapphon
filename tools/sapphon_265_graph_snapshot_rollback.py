#!/usr/bin/env python3
"""SAPPHON-265: signed retained DAG checkpoint versus total restored snapshot.

A caller-supplied signed checkpoint is source-owned evidence, not an external
monotonic trust root. A full graph/receipt/conflict rollback is detected only
relative to later retained bytes; common-administrator rollback remains open.
Original synthetic fork bodies are independently re-read but NOT independently
custodied. Reconciliation and recovery remain HOLD.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_264_deep_dag_mutation as ancestry

SCHEMA="sapphon-265-signed-graph-highwater-v1"
MAX_INPUT=4*1024*1024
GRAPH_LIMIT=48
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canon(v)).hexdigest()
def hex64(v):return isinstance(v,str) and len(v)==64 and all(c in "0123456789abcdef" for c in v)

def edges(graph):
    if type(graph) is not dict or len(graph)>GRAPH_LIMIT:
        raise ValueError("INVALID_GRAPH")
    result=set()
    for child,parents in graph.items():
        if type(child) is not str or not child or type(parents) is not list or not parents:
            raise ValueError("INVALID_GRAPH_NODE")
        if len(parents)>GRAPH_LIMIT or any(type(p) is not str or not p for p in parents):
            raise ValueError("INVALID_PARENT_SET")
        if len(set(parents))!=len(parents):
            raise ValueError("DUPLICATE_PARENT")
        result.update((p,child) for p in parents)
    if len(result)>GRAPH_LIMIT:raise ValueError("GRAPH_EDGE_LIMIT")
    return result

def verify_checkpoint(envelope,key_pin,nonce):
    faults=[]
    if type(envelope) is not dict or set(envelope)!={"payload","public_key_pem","signature_base64"}:
        return ["GRAPH_CHECKPOINT_ENVELOPE_INVALID"],None
    payload=envelope["payload"]
    fields={"schema","challenge_nonce","checkpoint_epoch","qualified_edges",
            "ancestry_digest","conflict_digest","conflict_count","receipt_inventory_digest",
            "fork_digest_inventory","claimed_custodian"}
    if type(payload) is not dict or set(payload)!=fields or payload.get("schema")!=SCHEMA:
        return ["GRAPH_CHECKPOINT_PAYLOAD_INVALID"],None
    if not hex64(nonce) or payload["challenge_nonce"]!=nonce:
        faults.append("GRAPH_CHALLENGE_NONCE_NOT_BOUND")
    if type(payload["checkpoint_epoch"]) is not int or payload["checkpoint_epoch"]<0:
        faults.append("GRAPH_EPOCH_INVALID")
    if type(payload["claimed_custodian"]) is not str or not payload["claimed_custodian"]:
        faults.append("GRAPH_CUSTODIAN_INVALID")
    for k in ("ancestry_digest","conflict_digest","receipt_inventory_digest"):
        if not hex64(payload[k]):faults.append("GRAPH_DIGEST_INVALID")
    if type(payload["qualified_edges"]) is not list or len(payload["qualified_edges"])>GRAPH_LIMIT or any(
        type(e) is not list or len(e)!=2 or any(type(x) is not str or not x for x in e)
        for e in payload["qualified_edges"]):
        faults.append("GRAPH_EDGE_LIST_INVALID")
    if type(payload["fork_digest_inventory"]) is not dict or len(payload["fork_digest_inventory"])!=2 or any(
        not hex64(v) for v in payload["fork_digest_inventory"].values()):
        faults.append("FORK_DIGEST_INVENTORY_INVALID")
    public=envelope["public_key_pem"]
    if type(public) is not str or hashlib.sha256(public.encode()).hexdigest()!=key_pin:
        faults.append("GRAPH_SIGNER_PIN_MISMATCH")
    try:
        key=load_pem_public_key(public.encode())
        if not isinstance(key,Ed25519PublicKey):raise ValueError("NOT_ED25519")
        key.verify(base64.b64decode(envelope["signature_base64"],validate=True),canon(payload))
    except Exception:
        faults.append("GRAPH_CHECKPOINT_SIGNATURE_INVALID")
    return sorted(set(faults)),payload

def assess(restored_snapshot,retained_envelope,key_pin,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=ancestry.fork_reader.remote.fetch_https):
    problems=[]
    qualified=ancestry.assess(stages,rotations,attacks,nonce,manifest,origin,required_edges,fetcher)
    signed_faults,payload=verify_checkpoint(retained_envelope,key_pin,nonce)
    problems.extend(signed_faults)
    remote=qualified["full_predecessor_evidence"]["all_stage_evidence"][-1]["full_source_audit"]["complete_remote_fork_readback"]
    observed_forks={r["id"]:r["bytes_sha256"] for r in remote["observations"] if r.get("branch") is not None}
    if remote["complete_branches_verified"]!=2 or len(remote["forks_retained"])!=1:
        problems.append("COMPLETE_CONFLICTING_FORK_READBACK_MISSING")
    graph=qualified["qualified_multi_parent_graph"]
    current_edges=sorted([list(x) for x in edges(graph)])
    conflicts=qualified["historical_signed_conflicts"]
    enrollment=qualified["full_predecessor_evidence"]["all_known_signed_custodians"]
    signed_inventory={name:claim["receipt_sha256"] for name,claim in enrollment.items()}
    if payload is not None:
        if payload["qualified_edges"]!=current_edges:
            problems.append("RETAINED_GRAPH_EDGES_NOT_CURRENT")
        if payload["ancestry_digest"]!=digest(graph):
            problems.append("RETAINED_GRAPH_BODY_SUBSTITUTED")
        if payload["conflict_digest"]!=digest(conflicts) or payload["conflict_count"]!=len(conflicts):
            problems.append("RETAINED_HISTORIC_CONFLICT_BINDING_INVALID")
        if payload["receipt_inventory_digest"]!=digest(signed_inventory):
            problems.append("RETAINED_RECEIPT_INVENTORY_MISMATCH")
        if payload["fork_digest_inventory"]!=observed_forks:
            problems.append("RETAINED_FORK_DIGEST_MISMATCH")
    snap_fields={"qualified_graph","historical_conflicts","signed_receipt_inventory",
                 "fork_digest_inventory","snapshot_epoch"}
    if type(restored_snapshot) is not dict or set(restored_snapshot)!=snap_fields:
        problems.append("RESTORED_GRAPH_SNAPSHOT_SCHEMA_INVALID")
        restored_snapshot={}
    old_graph=restored_snapshot.get("qualified_graph")
    try:
        old_edges=edges(old_graph)
        deltas=sorted([list(e) for e in set(map(tuple,current_edges))-old_edges])
        unexpected=sorted([list(e) for e in old_edges-set(map(tuple,current_edges))])
    except (TypeError,ValueError):
        deltas=[];unexpected=[];problems.append("RESTORED_GRAPH_INVALID")
    if deltas:problems.append("GRAPH_EDGE_ROLLBACK_EXPOSED")
    if unexpected:problems.append("RESTORED_GRAPH_UNKNOWN_EDGES")
    old_conflicts=restored_snapshot.get("historical_conflicts")
    if type(old_conflicts) is not list:
        problems.append("RESTORED_CONFLICT_INVENTORY_INVALID");old_conflicts=[]
    lost_conflicts=[c for c in conflicts if digest(c) not in {digest(x) for x in old_conflicts}]
    if lost_conflicts:problems.append("HISTORICAL_CONFLICT_ERASURE_EXPOSED")
    old_receipts=restored_snapshot.get("signed_receipt_inventory")
    if type(old_receipts) is not dict:
        problems.append("RESTORED_RECEIPT_INVENTORY_INVALID");old_receipts={}
    lost_receipts={k:v for k,v in signed_inventory.items() if old_receipts.get(k)!=v}
    if lost_receipts:problems.append("SIGNED_RECEIPT_INVENTORY_ROLLBACK_EXPOSED")
    if restored_snapshot.get("fork_digest_inventory")!=observed_forks:
        problems.append("RESTORED_FORK_EVIDENCE_MISSING_OR_SUBSTITUTED")
    epoch=restored_snapshot.get("snapshot_epoch")
    if type(epoch) is not int or epoch<0:
        problems.append("RESTORED_SNAPSHOT_EPOCH_INVALID")
    elif payload is not None:
        if epoch>=payload["checkpoint_epoch"]:
            problems.append("RETAINED_CHECKPOINT_NOT_NEWER")
        else:problems.append("OLDER_GRAPH_SNAPSHOT_OBSERVED")
    if not signed_faults and not (
         {"RETAINED_GRAPH_EDGES_NOT_CURRENT","RETAINED_GRAPH_BODY_SUBSTITUTED",
          "RETAINED_HISTORIC_CONFLICT_BINDING_INVALID",
          "RETAINED_RECEIPT_INVENTORY_MISMATCH",
          "RETAINED_FORK_DIGEST_MISMATCH"} & set(problems)
    ):
        available_retention=True
    else:available_retention=False
    report={"schema":"sapphon-265-rollback-qualification-v1",
      "state":"SIGNED_GRAPH_SNAPSHOT_ROLLBACK_FORENSIC_HOLD",
      "restored_snapshot_retained":restored_snapshot,
      "signed_retained_checkpoint":retained_envelope,
      "full_reconstructed_source_owned_graph":qualified,
      "missing_signed_graph_edges":deltas,
      "unexpected_restored_edges":unexpected,
      "missing_historical_conflicts":lost_conflicts,
      "missing_or_substituted_receipt_claims":lost_receipts,
      "currently_observed_fork_byte_digests":observed_forks,
      "retained_checkpoint_qualified_relative_to_source_owned_evidence":available_retention,
      "whole_graph_rollback_exposed_relative_to_retained_checkpoint":bool(
          available_retention and deltas and lost_conflicts),
      "faults":sorted(set(problems)),
      "blockers":sorted(set(problems+[
         "EXTERNAL_CUSTODIAN_RETENTION_NOT_AUTHENTICATED",
         "COMMON_ADMIN_ROLLBACK_OF_SNAPSHOT_AND_CHECKPOINT_NOT_EXCLUDED",
         "INDEPENDENT_ED25519_TRUST_ROOT_NOT_ESTABLISHED",
         "PHYSICAL_RESTART_AND_AUTHENTICATED_UTC_UNVERIFIED",
         "ORIGINAL_SIGNED_SESSION_FORK_EXTERNAL_CUSTODY_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
      "lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=digest(report)
    return report

def main():
    p=argparse.ArgumentParser()
    for field in ("snapshot","envelope","key-pin","nonce","stages","rotations",
                  "attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    r=assess(read(a.snapshot),read(a.envelope),a.key_pin,a.nonce,read(a.stages),
       read(a.rotations),read(a.attacks),read(a.manifest),a.origin,read(a.required_edges))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],r["whole_graph_rollback_exposed_relative_to_retained_checkpoint"],r["decision"])
if __name__=="__main__":main()
