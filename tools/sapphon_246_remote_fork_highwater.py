#!/usr/bin/env python3
"""SAPPHON-246 — full-fork remote byte parity and restartable local highwater.

Real HTTPS acquisitions of source-owned fixtures can prove byte parity, not
independent custodians or machine restart. Every result retains both forks;
no recovery or winner election is possible.
"""
import argparse,hashlib,json,pathlib
import sapphon_241_full_fork_readback as readback

SCHEMA="sapphon-246-local-acquisition-highwater-v1"
MAX_FILE=4*1024*1024
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def hex64(x):return readback.hex64(x)
def empty_state():
    return {"schema":SCHEMA,"epoch":-1,"fork_head_digests":{},
            "last_acquisition_sha256":None,"last_nonce":None}

def qualify(manifest,epoch,nonce,previous=None,fetcher=readback.remote.fetch_https):
    hard=[]
    if type(epoch) is not int or epoch<0:hard.append("EPOCH_INVALID")
    if not hex64(nonce):hard.append("NONCE_INVALID")
    if previous is None:previous=empty_state()
    if (type(previous) is not dict or set(previous)!=set(empty_state())
        or previous.get("schema")!=SCHEMA or type(previous.get("epoch")) is not int
        or previous["epoch"]< -1 or type(previous.get("fork_head_digests")) is not dict
        or (previous["last_acquisition_sha256"] is not None and
            not hex64(previous["last_acquisition_sha256"]))
        or (previous["last_nonce"] is not None and not hex64(previous["last_nonce"]))):
        hard.append("PRIOR_STATE_INVALID");previous=empty_state()
    if type(epoch) is int and epoch<=previous["epoch"]:
        hard.append("EPOCH_REPLAY_OR_ROLLBACK")
    if nonce==previous["last_nonce"] and nonce is not None:
        hard.append("CHALLENGE_NONCE_REPLAY")
    observation=readback.assess(manifest,fetcher)
    if observation["complete_branches_verified"]!=2:
        hard.append("COMPLETE_FORK_PARITY_MISSING")
    if len(observation["forks_retained"])!=1:
        hard.append("FORK_PAIR_NOT_VERIFIED")
    if len(observation["declared_ancestry_roots"])!=1:
        hard.append("SOURCE_ANCESTRY_CHANGED")
    verified={}
    for item in observation["observations"]:
        if item.get("branch") is not None:
            verified[item["id"]]={"bytes_sha256":item["bytes_sha256"],
                 "branch_sha256":item["branch_sha256"],
                 "record_head_sha256":item["branch"]["records"][-1]["record_sha256"],
                 "sequence":item["branch"]["sequence"]}
        else:hard.extend(item.get("faults",[]))
    if len(verified)!=2:hard.append("TWO_DISTINCT_BRANCH_IDS_REQUIRED")
    for branch,old in previous["fork_head_digests"].items():
        newer=verified.get(branch)
        if newer is None:hard.append("RETAINED_FORK_DISAPPEARED")
        elif newer!=old:hard.append("RETAINED_FORK_ROLLBACK_OR_MUTATION")
    # Local state is a proposal until committed outside an attacker's control.
    proposed={"schema":SCHEMA,"epoch":epoch,
         "fork_head_digests":verified,
         "last_acquisition_sha256":None,
         "last_nonce":nonce}
    result={"schema":"sapphon-246-remote-parity-qualification-v1",
         "state":"SOURCE_OWNED_REMOTE_PARITY_RESTART_HOLD",
         "previous_local_highwater":previous,"epoch":epoch,"challenge_nonce":nonce,
         "remote_observation":observation,
         "parity_faults":sorted(set(hard)),
         "source_owned_parity_qualified":not hard,
         "independently_authenticated_witnesses":0,
         "blockers":sorted(set(hard+[
            "INDEPENDENT_SOURCE_CUSTODY_UNVERIFIED",
            "ACTUAL_CUSTODIAN_RESTART_UNVERIFIED",
            "OUT_OF_BAND_HIGHWATER_PERSISTENCE_UNVERIFIED",
            "EXTERNAL_SIGNED_HISTORY_AUTHENTICATION_UNVERIFIED",
            "AUTHENTICATED_UTC_UNVERIFIED"])),
         "reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=sha(result)
    if not hard:
        proposed["last_acquisition_sha256"]=result["evidence_sha256"]
    else:
        proposed=previous
    result["proposed_local_state"]=proposed
    result["proposed_state_sha256"]=sha(proposed)
    return result

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--manifest",required=True)
    p.add_argument("--epoch",required=True,type=int)
    p.add_argument("--nonce",required=True)
    p.add_argument("--prior")
    p.add_argument("--out",required=True)
    p.add_argument("--next-state")
    args=p.parse_args()
    def load(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("INPUT_BOUND")
        return json.loads(f.read_text())
    out=qualify(load(args.manifest),args.epoch,args.nonce,
                load(args.prior) if args.prior else None)
    dest=pathlib.Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    if args.next_state:
        state=pathlib.Path(args.next_state)
        state.parent.mkdir(parents=True,exist_ok=True)
        state.write_text(json.dumps(out["proposed_local_state"],sort_keys=True,indent=2)+"\n")
    print(out["state"],out["source_owned_parity_qualified"],out["decision"])
if __name__=="__main__":main()
