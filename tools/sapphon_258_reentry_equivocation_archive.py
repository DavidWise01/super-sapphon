#!/usr/bin/env python3
"""SAPPHON-258 repeated re-entry and durable historical equivocation inventory.

Simulated source-owned custodians, not independent witnesses.
Preserves every signed claim, all contradictory same-height identities, and
both competing complete fork histories. No custody promotion or recovery.
"""
import argparse,hashlib,json,pathlib
import sapphon_257_reentry_equivocation as ancestor
import sapphon_255_partition_highwater as custody
import sapphon_241_full_fork_readback as forks

SCHEMA="sapphon-258-repeated-reentry-equivocation-v1"
MAX_STAGES=32
MAX_INPUT=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()

def assess(stages,nonce,manifest,fetcher=forks.remote.fetch_https):
    errors=[];retained=[];height_claims={};permanent_conflicts={};highwater={}
    prior_status={};return_cycles={};receipt_digests={};all_claims=[]
    if type(stages) is not list or not 2<=len(stages)<=MAX_STAGES:
        errors.append("REENTRY_STAGE_INVENTORY_INVALID");stages=[]
    # Preserve ancestral state-transition assessment as an additional independent
    # algorithmic check, not an independent source or witness.
    ancestor_assessment=ancestor.assess(stages,nonce,manifest,fetcher)
    for index,stage in enumerate(stages):
        faults=[]
        if type(stage) is not list or not 1<=len(stage)<=custody.MAX_CUSTODIANS:
            faults.append("STAGE_INVENTORY_INVALID");stage=[]
        audit=custody.assess(stage,nonce,manifest,fetcher)
        faults.extend(audit["faults"])
        verified={c["id"]:c for c in audit["valid_source_owned_signed_claims"]}
        for ob in stage:
            if type(ob) is not dict or type(ob.get("custodian_id")) is not str:continue
            ident=ob["custodian_id"];status=ob.get("status")
            prior_state=prior_status.get(ident)
            if status in ("PARTITIONED","DELAYED"):
                prior_status[ident]=status
                continue
            if status!="AVAILABLE":
                faults.append("CUSTODIAN_STATUS_UNSUPPORTED");continue
            claim=verified.get(ident)
            if claim is None:
                faults.append("AVAILABLE_REENTRY_UNVERIFIED")
                prior_status[ident]="INVALID_AVAILABLE"
                continue
            if prior_state in ("PARTITIONED","DELAYED"):
                return_cycles[ident]=return_cycles.get(ident,0)+1
                faults.append("SIGNED_CUSTODIAN_REENTRY_OBSERVED")
            prior_status[ident]="AVAILABLE"
            # Keep claims indexed by actual signed height, not merely the
            # latest max. Earlier contradictions must outlive later height increases.
            height=(claim["escrow_epoch"],claim["row_count"])
            key=(ident,height)
            state=(claim["head"],claim["ledger_digest"])
            existing=height_claims.setdefault(key,{})
            existing.setdefault(state,[]).append({"stage":index,"receipt_sha256":claim["receipt_sha256"]})
            if len(existing)>1:
                permanent_conflicts.setdefault(key,[]).append(index)
                faults.append("HISTORICAL_EQUIVOCATION_PERMANENT")
            seen=receipt_digests.setdefault(ident,set())
            if claim["receipt_sha256"] in seen:
                faults.append("HISTORICAL_RECEIPT_REPLAY")
            seen.add(claim["receipt_sha256"])
            earlier=highwater.get(ident)
            if earlier is not None:
                if claim["row_count"]<earlier["row_count"]:
                    faults.append("REENTRY_SEQUENCE_ROLLBACK")
                if claim["escrow_epoch"]<earlier["escrow_epoch"]:
                    faults.append("REENTRY_EPOCH_ROLLBACK")
            if earlier is None or height>(earlier["escrow_epoch"],earlier["row_count"]):
                highwater[ident]={"escrow_epoch":height[0],"row_count":height[1]}
            all_claims.append({"stage":index,"custodian_id":ident,"signed_claim":claim})
        remote=audit["complete_remote_fork_readback"]
        if remote["complete_branches_verified"]!=2 or len(remote["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_FORKS_REQUIRED")
        if permanent_conflicts: faults.append("PREVIOUS_EQUIVOCATION_STILL_PRESENT")
        retained.append({"stage":index,"source_observations":stage,
                         "signed_readback_audit":audit,
                         "faults":sorted(set(faults)),
                         "highwaters_after_stage":dict(highwater),
                         "conflict_count_after_stage":len(permanent_conflicts)})
        errors.extend(faults)
    for ident,state in prior_status.items():
        if state in ("PARTITIONED","DELAYED"):errors.append("UNHEALED_PARTITION_RETAINED")
    conflicts=[{"custodian_id":ident,"escrow_epoch":height[0],
                "row_count":height[1],
                "distinct_signed_states":[
                    {"head":state[0],"ledger_digest":state[1],"occurrences":occurrences}
                    for state,occurrences in states.items()],
                "contradiction_seen_at_stages":sorted(set(permanent_conflicts[(ident,height)]))}
          for (ident,height),states in height_claims.items() if len(states)>1]
    if not conflicts:errors.append("NO_EQUIVOCATION_DEMONSTRATED")
    result={"schema":SCHEMA,"state":"REPEATED_REENTRY_EQUIVOCATION_PRESERVATION_HOLD",
      "stages_retained":retained,"historical_signed_claims":all_claims,
      "permanent_equivocation_archive":conflicts,
      "observed_reentry_cycles":return_cycles,
      "conservative_highwater":highwater,
      "ancestor_assessment_retained":ancestor_assessment,
      "faults":sorted(set(errors)),
      "blockers":sorted(set(errors+[
         "ALL_CUSTODIAN_EVENTS_SOURCE_OWNED_SYNTHETIC",
         "EXTERNAL_HIGHWATER_DURABILITY_NOT_AUTHENTICATED",
         "THREE_INDEPENDENT_WITNESS_ROOTS_NOT_VERIFIED",
         "COMPLETE_ORIGINAL_SIGNED_FORK_CUSTODY_UNVERIFIED",
         "REAL_PARTITION_AND_RESTART_NOT_OBSERVED",
         "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result
def main():
    p=argparse.ArgumentParser()
    for field in ("stages","nonce","manifest","out"):p.add_argument("--"+field,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_INPUT:raise ValueError("FILE_TOO_LARGE")
        return json.loads(f.read_text())
    report=assess(read(a.stages),a.nonce,read(a.manifest))
    out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(report["state"],len(report["permanent_equivocation_archive"]),report["decision"])
if __name__=="__main__":main()
