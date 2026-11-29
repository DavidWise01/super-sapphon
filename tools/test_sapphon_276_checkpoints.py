#!/usr/bin/env python3
"""SAPPHON-276: independent native process invocations of 275+276 binaries.

Competing heads, interrupted replacement, digest substitution, missing
generations and source-owned full rollback are checked fail-closed.
"""
import json,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("USAGE: test.py binary276 binary275 [out]")
BIN276=pathlib.Path(sys.argv[1]).resolve()
BIN275=pathlib.Path(sys.argv[2]).resolve()
def run(binary,operation,folder,*args,success=True,expected=None):
    command=[str(binary),operation,str(folder)]
    if binary==BIN276:command.append(str(BIN275))
    command.extend(map(str,args))
    r=subprocess.run(command,capture_output=True,text=True,timeout=20)
    output=(r.stdout+"\n"+r.stderr).strip()
    if (r.returncode==0)!=success:raise AssertionError((operation,success,r.returncode,output))
    if expected not in (None,"") and expected not in output:raise AssertionError((operation,expected,output))
    return {"command":operation,"exit_code":r.returncode,"diagnostic":output[:350]}
rows=[]
with tempfile.TemporaryDirectory(prefix="sapphon276-") as tmp:
    root=pathlib.Path(tmp);live=root/"live"
    rows.append(run(BIN275,"init",live,"0"*64,expected="INIT_COUNTER_0_HOLD"))
    rows.append(run(BIN276,"seal",live,expected="CHECKPOINT_0_SEALED_HOLD"))
    rows.append(run(BIN276,"inspect",live,expected="CHECKPOINT_0_VERIFIED_SOURCE_OWNED_HOLD"))
    snap0=root/"snap0";shutil.copytree(live,snap0)
    rows.append(run(BIN275,"advance",live,"1"*64,expected="ADVANCE_DURABLE_HOLD"))
    rows.append(run(BIN276,"seal-next",live,expected="CHECKPOINT_1_SEALED_HOLD"))
    rows.append(run(BIN276,"inspect",live,expected="CHECKPOINT_1_VERIFIED_SOURCE_OWNED_HOLD"))
    snap1=root/"snap1";shutil.copytree(live,snap1)
    rows.append(run(BIN275,"advance",live,"2"*64,expected="ADVANCE_DURABLE_HOLD"))
    rows.append(run(BIN276,"seal-next",live,expected="CHECKPOINT_2_SEALED_HOLD"))
    rows.append(run(BIN276,"inspect",live,expected="CHECKPOINT_2_VERIFIED_SOURCE_OWNED_HOLD"))
    latest=root/"latest";shutil.copytree(live,latest)
    anchor=root/"source-owned-anchor.txt"
    rows.append(run(BIN276,"anchor",live,anchor,expected="SOURCE_OWNED_ANCHOR_CREATED_NO_INDEPENDENT_CUSTODY"))
    rows.append(run(BIN276,"inspect-anchor",live,anchor,expected="SOURCE_OWNED_ANCHOR_MATCH_NOT_INDEPENDENT_HOLD"))
    # An older full owner-controlled state is internally coherent and passes
    # inspection, but mismatches a separately retained later *source-owned*
    # reference. The reference is NOT evidence of independent external custody.
    rows.append(run(BIN276,"inspect",snap1,expected="CHECKPOINT_1_VERIFIED_SOURCE_OWNED_HOLD"))
    rows.append(run(BIN276,"inspect-anchor",snap1,anchor,success=False,expected="SOURCE_OWNED_ANCHOR_CONFLICT"))
    # Aborting the native checkpoint writer persists an incomplete pending
    # replacement. The next operating-system process rejects it.
    rows.append(run(BIN276,"abort-pending",live,success=False))
    rows.append(run(BIN276,"inspect",live,success=False,expected="INTERRUPTED_ATOMIC_REPLACEMENT"))
    # A distinct forked head is never selected as winner.
    fork=root/"fork";shutil.copytree(latest,fork)
    (fork/"checkpoints"/"fork-epoch2.claim").write_text("competing-hypothesis\n")
    rows.append(run(BIN276,"inspect",fork,success=False,expected="COMPETING_CHECKPOINT_HEAD"))
    # A digest-altered prior generation must not be accepted.
    damaged=root/"damaged";shutil.copytree(latest,damaged)
    file=damaged/"checkpoints"/"gen-0000000000000001.chk"
    b=bytearray(file.read_bytes());b[12]^=1;file.write_bytes(b)
    rows.append(run(BIN276,"inspect",damaged,success=False,expected="CHECKPOINT_SHA256_MISMATCH"))
    missing=root/"missing";shutil.copytree(latest,missing)
    (missing/"checkpoints"/"gen-0000000000000001.chk").unlink()
    rows.append(run(BIN276,"inspect",missing,success=False,expected="CHECKPOINT_MISSING"))
    extra=root/"extra";shutil.copytree(latest,extra)
    (extra/"checkpoints"/"gen-0000000000000003.chk").write_text("extra-generation\n")
    rows.append(run(BIN276,"inspect",extra,success=False,expected="UNREFERENCED_NEWER_CHECKPOINT"))
    stale=root/"stale-head";shutil.copytree(latest,stale)
    original=(stale/"checkpoints"/"gen-0000000000000001.chk").read_text().strip().split("|")[-1]
    (stale/"checkpoints"/"checkpoint-head").write_text("1|"+original+"\n")
    rows.append(run(BIN276,"inspect",stale,success=False,expected="UNREFERENCED_NEWER_CHECKPOINT"))
    latest_corrupt=root/"journal-corrupt";shutil.copytree(latest,latest_corrupt)
    raw=bytearray((latest_corrupt/"journal.bin").read_bytes());raw[24]^=1
    (latest_corrupt/"journal.bin").write_bytes(raw)
    rows.append(run(BIN276,"inspect",latest_corrupt,success=False,expected="NATIVE275_HOLD"))
    result={"schema":"sapphon-276-rust-hash-linked-checkpoints-v1",
            "native_separate_process_calls":rows,
            "checkpoint_generations":[0,1,2],
            "real_native_abort_observed":True,
            "interrupted_atomic_replacement_rejected":True,
            "competing_checkpoint_head_rejected":True,
            "source_owned_anchor_detected_stale_snapshot":True,
            "full_owner_snapshot_rollback_without_anchor_detectable":False,
            "external_anchor_independently_authenticated":False,
            "independently_authenticated_witnesses":0,
            "reconciliation":"NO_WINNER_SELECTED","recovery_authorized":False,
            "lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>3:
        out=pathlib.Path(sys.argv[3]);out.parent.mkdir(parents=True,exist_ok=True)
        out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_276_NATIVE_SHA256_3_GENERATIONS_RESTART_COMPETING_HEAD_NO_EXTERNAL_ANCHOR_HOLD",len(rows))
