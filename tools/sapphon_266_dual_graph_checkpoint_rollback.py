#!/usr/bin/env python3
"""SAPPHON-266: double graph/checkpoint rollback and signed continuity HOLD.

All keys, trust pins, claimed custodians and receipts are source-owned
negative controls. A dual-signed continuity document binds old and newer
checkpoints but does not establish durable external custody or protect against
common administrator rollback of every copy.
"""
import argparse,base64,hashlib,json,pathlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sapphon_265_graph_snapshot_rollback as prior

SCHEMA="sapphon-266-graph-checkpoint-continuity-v1"
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def signature_valid(pem,signature,body):
    try:
        k=load_pem_public_key(pem.encode())
        if not isinstance(k,Ed25519PublicKey):return False
        k.verify(base64.b64decode(signature,validate=True),canon(body))
        return True
    except Exception:return False

def assess(snapshot,local_envelope,retained_envelope,continuity,
           local_pin,retained_pin,nonce,stages,rotations,attacks,
           manifest,origin,required_edges,fetcher=prior.ancestry.fork_reader.remote.fetch_https):
    issues=[]
    old_err,old_body=prior.verify_checkpoint(local_envelope,local_pin,nonce)
    new_err,new_body=prior.verify_checkpoint(retained_envelope,retained_pin,nonce)
    issues.extend("LOCAL_"+x for x in old_err)
    issues.extend("RETAINED_"+x for x in new_err)
    if type(continuity) is not dict or set(continuity)!={
        "payload","old_signature_base64","new_signature_base64"}:
        issues.append("CONTINUITY_SCHEMA_INVALID");body=None
    else:
        body=continuity["payload"]
        expected={"schema","challenge_nonce","old_checkpoint_sha256","new_checkpoint_sha256",
                  "old_signer_pin","new_signer_pin","old_epoch","new_epoch",
                  "source_ancestry_claim"}
        if type(body) is not dict or set(body)!=expected or body.get("schema")!=SCHEMA:
            issues.append("CONTINUITY_PAYLOAD_INVALID");body=None
    if body is not None:
        if not isinstance(body["source_ancestry_claim"],str) or not body["source_ancestry_claim"]:
            issues.append("CONTINUITY_ANCESTRY_LABEL_INVALID")
        if body["challenge_nonce"]!=nonce or not prior.hex64(nonce):
            issues.append("CONTINUITY_NONCE_MISMATCH")
        if body["old_checkpoint_sha256"]!=digest(local_envelope):
            issues.append("CONTINUITY_OLD_RECEIPT_REPLACED")
        if body["new_checkpoint_sha256"]!=digest(retained_envelope):
            issues.append("CONTINUITY_NEW_RECEIPT_REPLACED")
        if body["old_signer_pin"]!=local_pin or body["new_signer_pin"]!=retained_pin:
            issues.append("CONTINUITY_SIGNER_PINS_MISMATCH")
        if old_body is not None and body["old_epoch"]!=old_body["checkpoint_epoch"]:
            issues.append("CONTINUITY_OLD_EPOCH_MISMATCH")
        if new_body is not None and body["new_epoch"]!=new_body["checkpoint_epoch"]:
            issues.append("CONTINUITY_NEW_EPOCH_MISMATCH")
        if (type(body["old_epoch"]) is not int or type(body["new_epoch"]) is not int
             or body["new_epoch"]<=body["old_epoch"]):
            issues.append("CONTINUITY_NONADVANCING_EPOCH")
        if not signature_valid(local_envelope.get("public_key_pem","") if type(local_envelope) is dict else "",
              continuity["old_signature_base64"],body):
            issues.append("CONTINUITY_OLD_SIGNATURE_INVALID")
        if not signature_valid(retained_envelope.get("public_key_pem","") if type(retained_envelope) is dict else "",
              continuity["new_signature_base64"],body):
            issues.append("CONTINUITY_NEW_SIGNATURE_INVALID")
    # Validate BOTH signed checkpoints against their intended state. A signed
    # older checkpoint is not itself an error; it is a rollback datum.
    if old_body is not None and type(snapshot) is dict:
        old_graph=snapshot.get("qualified_graph")
        try:old_edges=sorted([list(e) for e in prior.edges(old_graph)])
        except (ValueError,TypeError):
            issues.append("LOCAL_GRAPH_INVALID");old_edges=None
        if old_edges is not None and old_body["qualified_edges"]!=old_edges:
            issues.append("LOCAL_CHECKPOINT_EDGE_BINDING_INVALID")
        if old_body["ancestry_digest"]!=digest(old_graph):
            issues.append("LOCAL_CHECKPOINT_GRAPH_BINDING_INVALID")
        conflicts=snapshot.get("historical_conflicts")
        if (old_body["conflict_digest"]!=digest(conflicts) or
           old_body["conflict_count"]!=(len(conflicts) if type(conflicts) is list else -1)):
            issues.append("LOCAL_CHECKPOINT_CONFLICT_BINDING_INVALID")
        if old_body["receipt_inventory_digest"]!=digest(snapshot.get("signed_receipt_inventory")):
            issues.append("LOCAL_CHECKPOINT_RECEIPTS_BINDING_INVALID")
        if old_body["fork_digest_inventory"]!=snapshot.get("fork_digest_inventory"):
            issues.append("LOCAL_CHECKPOINT_FORK_BINDING_INVALID")
        if old_body["checkpoint_epoch"]!=snapshot.get("snapshot_epoch"):
            issues.append("LOCAL_CHECKPOINT_EPOCH_BINDING_INVALID")
    else:issues.append("LOCAL_SIGNED_SNAPSHOT_UNVERIFIABLE")
    later=prior.assess(snapshot,retained_envelope,retained_pin,nonce,
                     stages,rotations,attacks,manifest,origin,required_edges,fetcher)
    issues.extend(later["faults"])
    old_set=set()
    if old_body is not None and type(old_body.get("qualified_edges")) is list:
        try:old_set={tuple(e) for e in old_body["qualified_edges"]}
        except TypeError:issues.append("LOCAL_CHECKPOINT_EDGE_LIST_UNUSABLE")
    new_set=set()
    if new_body is not None and type(new_body.get("qualified_edges")) is list:
        try:new_set={tuple(e) for e in new_body["qualified_edges"]}
        except TypeError:issues.append("RETAINED_CHECKPOINT_EDGE_LIST_UNUSABLE")
    missing_edges=sorted([list(e) for e in new_set-old_set])
    if missing_edges:issues.append("SIGNED_CHECKPOINT_GRAPH_GAP_EXPOSED")
    if old_set-new_set:issues.append("CHECKPOINT_ANCESTRY_DIVERGED")
    lost_conflict=bool(later["missing_historical_conflicts"])
    if lost_conflict:issues.append("SIGNED_CHECKPOINT_HISTORIC_CONFLICT_GAP")
    lost_receipts=bool(later["missing_or_substituted_receipt_claims"])
    if lost_receipts:issues.append("SIGNED_CHECKPOINT_RECEIPT_GAP")
    checkpoint_qualified=not (old_err or new_err or any(x.startswith(("LOCAL_CHECKPOINT_","CONTINUITY_")) for x in issues))
    qualified=bool(checkpoint_qualified and later[
        "retained_checkpoint_qualified_relative_to_source_owned_evidence"] and missing_edges and lost_conflict)
    report={"schema":SCHEMA,"state":"DUAL_GRAPH_AND_CHECKPOINT_ROLLBACK_HOLD",
       "restored_snapshot_retained":snapshot,
       "restored_signed_checkpoint_retained":local_envelope,
       "later_signed_checkpoint_retained":retained_envelope,
       "dual_signed_continuity_retained":continuity,
       "whole_previous_qualification":later,
       "missing_edges_between_signed_checkpoints":missing_edges,
       "old_epoch":old_body.get("checkpoint_epoch") if old_body else None,
       "new_epoch":new_body.get("checkpoint_epoch") if new_body else None,
       "checkpoint_continuity_qualified_source_owned_only":checkpoint_qualified,
       "dual_rollback_exposed_relative_to_later_retained_checkpoint":qualified,
       "faults":sorted(set(issues)),
       "blockers":sorted(set(issues+[
           "EXTERNAL_LATER_CHECKPOINT_CUSTODY_NOT_AUTHENTICATED",
           "COMMON_ADMIN_ALL_CHECKPOINT_ROLLBACK_NOT_EXCLUDED",
           "ROTATION_OF_SIGNER_KEYS_NOT_PROOF_OF_INDEPENDENCE",
           "PHYSICAL_RESTART_AND_MONOTONIC_EXTERNAL_HIGHWATER_UNVERIFIED",
           "ORIGINAL_SIGNED_FORK_HISTORY_INDEPENDENT_CUSTODY_UNVERIFIED"])),
       "independently_authenticated_witnesses":0,
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=digest(report)
    return report
def main():
    p=argparse.ArgumentParser()
    for name in ("snapshot","local-envelope","retained-envelope","continuity",
       "local-pin","retained-pin","nonce","stages","rotations",
       "attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    def load(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    r=assess(load(a.snapshot),load(a.local_envelope),load(a.retained_envelope),
      load(a.continuity),a.local_pin,a.retained_pin,a.nonce,
      load(a.stages),load(a.rotations),load(a.attacks),load(a.manifest),
      a.origin,load(a.required_edges))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],r["dual_rollback_exposed_relative_to_later_retained_checkpoint"],r["decision"])
if __name__=="__main__":main()
