#!/usr/bin/env python3
"""SAPPHON-257: re-entry historical signed-receipt equivocation and highwater HOLD.

Input observations are source-owned synthetic custody claims. This module
retains complete signed evidence, does not confuse re-entry with acceptance,
never selects a fork winner and never authorizes recovery.
"""
import argparse,hashlib,json,pathlib
import sapphon_255_partition_highwater as custody
import sapphon_241_full_fork_readback as forks

SCHEMA="sapphon-257-reentry-equivocation-v1"
MAX_STAGES=20
MAX_INPUT=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()

def assess(stages,challenge_nonce,manifest,fetcher=forks.remote.fetch_https):
    faults=[];evidence=[];observed=[];highwaters={};departed={};observed_signatures={}
    if type(stages) is not list or not 2<=len(stages)<=MAX_STAGES:
        faults.append("REENTRY_STAGE_INVENTORY_INVALID")
        stages=[]
    for index,stage in enumerate(stages):
        if type(stage) is not list or not 1<=len(stage)<=custody.MAX_CUSTODIANS:
            faults.append("STAGE_OBSERVATION_INVENTORY_INVALID");stage=[]
        source=custody.assess(stage,challenge_nonce,manifest,fetcher)
        issues=list(source["faults"])
        verified={c["id"]:c for c in source["valid_source_owned_signed_claims"]}
        for item in stage:
            if type(item) is not dict:continue
            ident=item.get("custodian_id")
            if type(ident) is not str:continue
            status=item.get("status")
            if status in ("PARTITIONED","DELAYED"):
                departed.setdefault(ident,[]).append(index)
                observed.append({"stage":index,"id":ident,"state":status,
                                 "receipt":None})
            elif status=="AVAILABLE":
                claim=verified.get(ident)
                if claim is None:
                    issues.append("REENTRY_OR_ACTIVE_READBACK_UNVERIFIED")
                    observed.append({"stage":index,"id":ident,
                                     "state":"INVALID_AVAILABLE_CLAIM",
                                     "observation":item})
                    continue
                previous=highwaters.get(ident)
                if ident in departed and departed[ident]:
                    issues.append("CUSTODIAN_REENTRY_OBSERVED_NOT_INDEPENDENT")
                    departed[ident]=[]
                    if previous is None:
                        issues.append("REENTRY_WITHOUT_SIGNED_PRIOR_HIGHWATER")
                if previous is not None:
                    if claim["row_count"]<previous["row_count"]:
                        issues.append("REENTERED_STALE_SIGNED_HIGHWATER")
                    if claim["escrow_epoch"]<previous["escrow_epoch"]:
                        issues.append("REENTERED_STALE_ESCROW_EPOCH")
                    if (claim["row_count"],claim["escrow_epoch"])==(
                       previous["row_count"],previous["escrow_epoch"]) and (
                       claim["ledger_digest"],claim["head"])!=(
                       previous["ledger_digest"],previous["head"]):
                        issues.append("HISTORICAL_SAME_HEIGHT_SIGNED_EQUIVOCATION")
                    if claim["source_root"]!=previous["source_root"]:
                        issues.append("CLAIMED_SOURCE_ROOT_MUTATION")
                observed_signatures.setdefault(ident,set()).add(claim["receipt_sha256"])
                observed.append({"stage":index,"id":ident,"state":"SIGNED_CLAIM",
                                 "claim":claim,"observation":item})
                if previous is None or (claim["row_count"],claim["escrow_epoch"])>(
                        previous["row_count"],previous["escrow_epoch"]):
                    highwaters[ident]={"row_count":claim["row_count"],
                        "escrow_epoch":claim["escrow_epoch"],
                        "ledger_digest":claim["ledger_digest"],
                        "head":claim["head"],"source_root":claim["source_root"]}
        readback=source["complete_remote_fork_readback"]
        if readback["complete_branches_verified"]!=2 or len(readback["forks_retained"])!=1:
            issues.append("BOTH_COMPLETE_FORK_HISTORIES_MANDATORY")
        evidence.append({"stage":index,"full_observations":stage,
             "source_owned_signed_assessment":source,
             "faults":sorted(set(issues)),
             "retained_highwaters":dict(highwaters)})
        faults.extend(issues)
    if not observed: faults.append("NO_CUSTODIAN_OBSERVATIONS")
    if any(seq for seq in departed.values()):
        faults.append("CUSTODIAN_PARTITION_NOT_FULLY_HEALED")
    out={"schema":SCHEMA,"state":"HISTORICAL_REENTRY_EQUIVOCATION_HOLD",
         "stages_retained":evidence,
         "append_only_observation_history":observed,
         "conservative_highwater":highwaters,
         "signed_receipt_inventory":{k:sorted(v) for k,v in observed_signatures.items()},
         "faults":sorted(set(faults)),
         "blockers":sorted(set(faults+[
            "SOURCE_OWNED_CUSTODIAN_SIMULATION_NOT_INDEPENDENT",
            "REENTRY_PHYSICAL_CUSTODY_NOT_AUTHENTICATED",
            "EXTERNAL_DURABLE_HIGHWATER_NOT_ESTABLISHED",
            "COMPLETE_ORIGINAL_SIGNED_HISTORY_EXTERNAL_CUSTODY_UNVERIFIED",
            "AUTHENTICATED_UTC_UNVERIFIED"])),
         "independently_authenticated_witnesses":0,
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out["evidence_sha256"]=digest(out)
    return out

def main():
    p=argparse.ArgumentParser()
    for field in ("stages","nonce","manifest","out"):
        p.add_argument("--"+field,required=True)
    args=p.parse_args()
    def read(file):
        path=pathlib.Path(file)
        if path.stat().st_size>MAX_INPUT:raise ValueError("INPUT_BOUND")
        return json.loads(path.read_text())
    r=assess(read(args.stages),args.nonce,read(args.manifest))
    out=pathlib.Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],len(r["append_only_observation_history"]),r["decision"])
if __name__=="__main__":main()
