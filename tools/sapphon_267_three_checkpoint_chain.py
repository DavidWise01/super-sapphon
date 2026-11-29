#!/usr/bin/env python3
"""SAPPHON-267: three-checkpoint continuity and missing epoch forensic HOLD.

A signed epoch 7 -> 9 -> 11 chain is qualified only when all three supplied
checkpoint bytes and both precisely bound dual-signed transitions survive.
Missing intermediate retention is a fault even if endpoint signatures verify.
All signers and pins are source-owned examples, never independent custody.
"""
import argparse,hashlib,json,pathlib
import sapphon_265_graph_snapshot_rollback as graph
import sapphon_266_dual_graph_checkpoint_rollback as continuity

SCHEMA="sapphon-267-three-checkpoint-chain-v1"
MAX_INPUT=4*1024*1024
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()

def assess(restored_snapshot,checkpoints,links,expected_epochs,nonce,
           stages,rotations,attacks,manifest,origin,required_edges,
           fetcher=graph.ancestry.fork_reader.remote.fetch_https):
    faults=[];checkpoint_evidence=[];link_evidence=[];by_epoch={};valid={}
    if type(expected_epochs) is not list or len(expected_epochs)!=3 or any(
          type(x) is not int or x<0 for x in expected_epochs) or not (
          expected_epochs[0]<expected_epochs[1]<expected_epochs[2]):
        faults.append("EXPECTED_EPOCH_CHAIN_INVALID");expected_epochs=[]
    if type(checkpoints) is not list or len(checkpoints)>12:
        faults.append("CHECKPOINT_INVENTORY_INVALID");checkpoints=[]
    if type(links) is not list or len(links)>12:
        faults.append("CONTINUITY_INVENTORY_INVALID");links=[]
    for index,item in enumerate(checkpoints):
        errors=[];body=None;envelope=None;pin=None
        if type(item) is not dict or set(item)!={"envelope","key_pin"}:
            errors.append("CHECKPOINT_INVENTORY_ITEM_INVALID")
        else:
            envelope=item["envelope"];pin=item["key_pin"]
            errors,body=graph.verify_checkpoint(envelope,pin,nonce)
        epoch=body.get("checkpoint_epoch") if body else None
        record={"index":index,"epoch":epoch,"full_checkpoint":item,"faults":sorted(set(errors)),
                "signature_qualified":not errors}
        checkpoint_evidence.append(record);faults.extend(errors)
        if type(epoch) is int:
            by_epoch.setdefault(epoch,[]).append(record)
            if not errors:valid.setdefault(epoch,[]).append(record)
    if expected_epochs:
        for epoch in expected_epochs:
            if epoch not in by_epoch:faults.append("EXPECTED_EPOCH_CHECKPOINT_MISSING")
            if len(by_epoch.get(epoch,[]))>1:faults.append("DUPLICATE_EPOCH_CHECKPOINT")
            if not valid.get(epoch):faults.append("EXPECTED_EPOCH_NOT_SIGNED_AND_VERIFIED")
        if expected_epochs[1] not in by_epoch:
            faults.append("INTERMEDIATE_CHECKPOINT_RETENTION_LOST")
    index_by_hash={}
    for record in checkpoint_evidence:
        obj=record["full_checkpoint"]
        if type(obj) is dict and type(obj.get("envelope")) is dict:
            index_by_hash.setdefault(digest(obj["envelope"]),[]).append(record)
    signed_edges=set()
    for index,link in enumerate(links):
        errors=[];body=None
        if type(link) is not dict or set(link)!={"payload","old_signature_base64","new_signature_base64"}:
            errors.append("CONTINUITY_SCHEMA_INVALID")
        else:
            body=link["payload"]
            required={"schema","challenge_nonce","old_checkpoint_sha256","new_checkpoint_sha256",
                      "old_signer_pin","new_signer_pin","old_epoch","new_epoch",
                      "source_ancestry_claim"}
            if type(body) is not dict or set(body)!=required or body.get("schema")!=continuity.SCHEMA:
                errors.append("CONTINUITY_PAYLOAD_INVALID");body=None
        if body is not None:
            old=body["old_epoch"];new=body["new_epoch"]
            if type(old) is not int or type(new) is not int or new<=old:
                errors.append("CONTINUITY_NONADVANCING_EPOCH")
            if expected_epochs and (old,new) not in set(zip(expected_epochs,expected_epochs[1:])):
                errors.append("UNEXPECTED_OR_SKIP_EPOCH_TRANSITION")
            if body["challenge_nonce"]!=nonce or not graph.hex64(nonce):
                errors.append("CONTINUITY_NONCE_MISMATCH")
            olds=index_by_hash.get(body["old_checkpoint_sha256"],[])
            news=index_by_hash.get(body["new_checkpoint_sha256"],[])
            if len(olds)!=1 or len(news)!=1:
                errors.append("CONTINUITY_REFERENCED_CHECKPOINT_MISSING")
            else:
                left=olds[0];right=news[0]
                if left["epoch"]!=old or right["epoch"]!=new:
                    errors.append("CONTINUITY_EPOCH_NOT_MATCHED")
                if left["full_checkpoint"]["key_pin"]!=body["old_signer_pin"] or right["full_checkpoint"]["key_pin"]!=body["new_signer_pin"]:
                    errors.append("CONTINUITY_KEY_PIN_MISMATCH")
                if not left["signature_qualified"] or not right["signature_qualified"]:
                    errors.append("CONTINUITY_ENDPOINT_SIGNATURE_UNQUALIFIED")
                a=left["full_checkpoint"]["envelope"]["public_key_pem"]
                b=right["full_checkpoint"]["envelope"]["public_key_pem"]
                if not continuity.signature_valid(a,link["old_signature_base64"],body):
                    errors.append("CONTINUITY_OLD_SIGNATURE_INVALID")
                if not continuity.signature_valid(b,link["new_signature_base64"],body):
                    errors.append("CONTINUITY_NEW_SIGNATURE_INVALID")
            if not errors:
                if (old,new) in signed_edges:errors.append("CONTINUITY_EDGE_REPLAY")
                else:signed_edges.add((old,new))
        link_evidence.append({"index":index,"full_link":link,
             "faults":sorted(set(errors)),"qualified":not errors})
        faults.extend(errors)
    required_links=set(zip(expected_epochs,expected_epochs[1:])) if expected_epochs else set()
    if signed_edges!=required_links:faults.append("COMPLETE_SIGNED_CHECKPOINT_CHAIN_MISSING")
    # A source-owned epoch 11 receipt binds the currently observed full graph;
    # it is not a durable external root. Even an absent middle checkpoint cannot
    # suppress graph-edge and historical conflict comparisons.
    latest=valid.get(expected_epochs[-1],[]) if expected_epochs else []
    comparison=None
    if len(latest)==1:
        item=latest[0]["full_checkpoint"]
        comparison=graph.assess(restored_snapshot,item["envelope"],item["key_pin"],nonce,
            stages,rotations,attacks,manifest,origin,required_edges,fetcher)
        faults.extend(comparison["faults"])
    else:faults.append("LATEST_SIGNED_GRAPH_REFERENCE_UNAVAILABLE")
    missing_edges=comparison["missing_signed_graph_edges"] if comparison else []
    missing_conflicts=comparison["missing_historical_conflicts"] if comparison else []
    missing_receipts=comparison["missing_or_substituted_receipt_claims"] if comparison else {}
    if missing_edges:faults.append("HISTORICAL_GRAPH_EDGES_ROLLED_BACK")
    if missing_conflicts:faults.append("HISTORICAL_CONFLICT_INVENTORY_ROLLED_BACK")
    if missing_receipts:faults.append("SIGNED_RECEIPT_INVENTORY_ROLLED_BACK")
    if comparison and comparison["currently_observed_fork_byte_digests"]!=latest[0]["full_checkpoint"]["envelope"]["payload"]["fork_digest_inventory"]:
        faults.append("FORK_CHECKPOINT_MISMATCH")
    qualified_chain=bool(required_links and signed_edges==required_links and
          all(len(valid.get(e,[]))==1 for e in expected_epochs) and
          len(links)==len(required_links))
    report={"schema":SCHEMA,"state":"THREE_CHECKPOINT_MISSING_EPOCH_FORENSIC_HOLD",
      "restored_snapshot_retained":restored_snapshot,
      "all_supplied_signed_checkpoints":checkpoint_evidence,
      "all_supplied_signed_continuity_links":link_evidence,
      "expected_epochs":expected_epochs,
      "observed_valid_continuity_edges":sorted([list(x) for x in signed_edges]),
      "full_latest_checkpoint_graph_comparison":comparison,
      "missing_historical_graph_edges":missing_edges,
      "missing_historical_conflicts":missing_conflicts,
      "missing_signed_receipts":missing_receipts,
      "complete_source_owned_checkpoint_chain_qualified":qualified_chain,
      "intermediate_checkpoint_missing":bool(expected_epochs and expected_epochs[1] not in by_epoch),
      "faults":sorted(set(faults)),
      "blockers":sorted(set(faults+[
        "ALL_CHECKPOINT_KEYS_SOURCE_OWNED",
        "LATER_CHECKPOINT_NOT_EXTERNALLY_CUSTODIED",
        "WHOLE_CHAIN_COMMON_OPERATOR_ROLLBACK_NOT_EXCLUDED",
        "EXTERNAL_DURABLE_HIGHWATER_UNVERIFIED",
        "ORIGINAL_SIGNED_FORK_HISTORY_INDEPENDENT_CUSTODY_UNVERIFIED",
        "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=digest(report)
    return report

def main():
    p=argparse.ArgumentParser()
    for field in ("snapshot","checkpoints","links","epochs","nonce","stages",
       "rotations","attacks","manifest","origin","required-edges","out"):
        p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    r=assess(read(a.snapshot),read(a.checkpoints),read(a.links),read(a.epochs),a.nonce,
          read(a.stages),read(a.rotations),read(a.attacks),read(a.manifest),a.origin,
          read(a.required_edges))
    target=pathlib.Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],r["intermediate_checkpoint_missing"],r["decision"])
if __name__=="__main__":main()
