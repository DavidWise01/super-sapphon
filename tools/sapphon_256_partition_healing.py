#!/usr/bin/env python3
"""SAPPHON-256: partition healing and non-destructive highwater convergence audit.

All source-owned custodian declarations are test claims. Partition healing,
signed delayed receipts, and monotonic highwater DO NOT establish independent
custody or authorize recovery. All stages and both fork bodies are preserved.
"""
import argparse,hashlib,json,pathlib
import sapphon_255_partition_highwater as prior
import sapphon_241_full_fork_readback as forks
SCHEMA="sapphon-256-partition-healing-v1"
MAX_STAGES=16
MAX_INPUT=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()

def assess(stages,nonce,manifest,fetcher=forks.remote.fetch_https):
    issues=[];stage_results=[];history=[];highwater={};seen_claims={};previous_partitioned=set()
    if type(stages) is not list or not 2<=len(stages)<=MAX_STAGES:
        issues.append("HEALING_STAGE_INVENTORY_INVALID");stages=[]
    for step,observations in enumerate(stages):
        stage_issues=[]
        if type(observations) is not list or len(observations)>prior.MAX_CUSTODIANS:
            stage_issues.append("STAGE_CUSTODIAN_INVENTORY_INVALID")
            observations=[]
        assessed=prior.assess(observations,nonce,manifest,fetcher)
        stage_issues.extend(assessed["faults"])
        current={}
        now_partitioned=set()
        for o in observations:
            if type(o) is not dict or type(o.get("custodian_id")) is not str:continue
            ident=o["custodian_id"]
            if o.get("status") in ("DELAYED","PARTITIONED"):
                now_partitioned.add(ident)
            elif o.get("status")=="AVAILABLE":
                current[ident]=o
        # A source can only be classified as healed when it is actually
        # represented by a signed, qualifying available receipt.
        for ident in sorted(previous_partitioned):
            candidate=current.get(ident)
            signed_ok=any(claim["id"]==ident for claim in assessed["valid_source_owned_signed_claims"])
            if candidate is None:
                stage_issues.append("PARTITION_NOT_HEALED")
            elif not signed_ok:
                stage_issues.append("HEALING_WITHOUT_VALID_SIGNED_READBACK")
        for claim in assessed["valid_source_owned_signed_claims"]:
            ident=claim["id"]
            marker=(claim["escrow_epoch"],claim["row_count"],claim["head"],claim["ledger_digest"])
            earlier=highwater.get(ident)
            if earlier is not None:
                if claim["row_count"]<earlier["row_count"]:
                    stage_issues.append("HEALED_HIGHWATER_ROLLBACK")
                if claim["escrow_epoch"]<earlier["escrow_epoch"]:
                    stage_issues.append("HEALED_ESCROW_EPOCH_ROLLBACK")
                if (claim["row_count"],claim["escrow_epoch"])==(earlier["row_count"],earlier["escrow_epoch"]) and (
                    claim["head"],claim["ledger_digest"])!=(earlier["head"],earlier["ledger_digest"]):
                    stage_issues.append("HEALED_SAME_HEIGHT_CONTRADICTION")
            # Same signed receipt under a different label is still same origin.
            seen_claims.setdefault((claim["receipt_sha256"],claim["source_root"]),set()).add(ident)
            history.append({"stage":step,"claim":claim})
            if earlier is None or (claim["row_count"],claim["escrow_epoch"])>(
                    earlier["row_count"],earlier["escrow_epoch"]):
                highwater[ident]={"row_count":claim["row_count"],
                    "escrow_epoch":claim["escrow_epoch"],
                    "head":claim["head"],"ledger_digest":claim["ledger_digest"]}
        for ident in sorted(now_partitioned):
            if ident not in previous_partitioned and step>0:
                stage_issues.append("NEW_PARTITION_DURING_HEALING")
        # Missing a custodian after prior available observation must not
        # be converted into approval by omission.
        if step>0:
            prior_ids={x["custodian_id"] for x in stages[step-1]
                  if type(x) is dict and type(x.get("custodian_id")) is str}
            missing=prior_ids-set(current)-now_partitioned
            if missing:stage_issues.append("CUSTODIAN_DISAPPEARED_DURING_HEALING")
        previous_partitioned=now_partitioned
        stage_results.append({"stage":step,"complete_stage_observations":observations,
            "source_audit":assessed,"faults":sorted(set(stage_issues)),
            "claimed_highwater_after_stage":dict(highwater)})
        issues.extend(stage_issues)
    if previous_partitioned:issues.append("UNHEALED_PARTITIONS_REMAIN")
    if any(len(ids)>1 for ids in seen_claims.values()):
        issues.append("IDENTICAL_RECEIPT_CROSS_LABEL_REPLAY")
    if not history:issues.append("NO_SIGNED_HIGHWATER_ACQUIRED")
    # Never assume top heights from different ancestry roots establish
    # consensus or grant recovery; conflicts remain permanent evidence.
    roots={}
    for entry in history:
        claim=entry["claim"]
        roots.setdefault(claim["source_root"],set()).add(claim["id"])
    out={"schema":SCHEMA,"state":"PARTITION_HEALING_NONDESTRUCTIVE_HIGHWATER_HOLD",
        "stage_evidence":stage_results,
        "append_only_signed_claim_history":history,
        "final_claimed_highwater":highwater,
        "declared_source_groups":{k:sorted(v) for k,v in roots.items()},
        "faults":sorted(set(issues)),
        "blockers":sorted(set(issues+[
            "INDEPENDENT_CUSTODIAN_ANCESTRY_NOT_AUTHENTICATED",
            "EXTERNAL_DURABLE_MONOTONIC_HIGHWATER_UNVERIFIED",
            "LIVE_NETWORK_PARTITION_NOT_OBSERVED",
            "REMOTE_RESTART_AND_AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out
def main():
    p=argparse.ArgumentParser()
    for field in ("stages","nonce","manifest","out"):p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    r=assess(read(a.stages),a.nonce,read(a.manifest))
    f=pathlib.Path(a.out);f.parent.mkdir(parents=True,exist_ok=True)
    f.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],len(r["append_only_signed_claim_history"]),r["decision"])
if __name__=="__main__":main()
