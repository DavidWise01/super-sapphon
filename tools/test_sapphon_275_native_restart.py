#!/usr/bin/env python3
"""SAPPHON-275 actual native child-process restart and corruption qualification.

A new process is spawned for every operation. Exit due to std::process::abort()
is observed from the parent, not simulated in the same process.
"""
import json,os,pathlib,shutil,subprocess,sys,tempfile
BINARY=pathlib.Path(sys.argv[1]).resolve()
NONCE0="0"*64;NONCE1="1"*64;NONCE2="2"*64;NONCE3="3"*64
def run(op,folder,nonce=None,success=True,expected=None):
    args=[str(BINARY),op,str(folder)]+([nonce] if nonce is not None else [])
    result=subprocess.run(args,capture_output=True,text=True,timeout=15)
    out=(result.stdout+"\n"+result.stderr).strip()
    if success and result.returncode!=0:raise AssertionError((op,"EXPECTED_SUCCESS",result.returncode,out))
    if not success and result.returncode==0:raise AssertionError((op,"EXPECTED_FAILURE",out))
    if expected and expected not in out:raise AssertionError((op,"MISSING_DIAGNOSTIC",expected,out))
    return {"command":op,"exit_code":result.returncode,"evidence":out[:600]}
results=[]
with tempfile.TemporaryDirectory(prefix="sapphon275-") as temp:
    root=pathlib.Path(temp)
    live=root/"live"
    results.append(run("init",live,NONCE0,expected="INIT_COUNTER_0_HOLD"))
    results.append(run("inspect",live,expected="SOURCE_OWNED_COUNTER_0_HOLD"))
    results.append(run("advance",live,NONCE1,expected="ADVANCE_DURABLE_HOLD"))
    results.append(run("inspect",live,expected="SOURCE_OWNED_COUNTER_1_HOLD"))
    baseline=root/"baseline"
    shutil.copytree(live,baseline)
    results.append(run("advance",live,NONCE1,False,"NONCE_REPLAY"))
    # A native Rust child aborts AFTER syncing journal record 2 but BEFORE
    # highwater update. The parent observes its abnormal process exit.
    results.append(run("abort-after-journal",live,NONCE2,False))
    results.append(run("inspect",live,success=False,expected="JOURNAL_AHEAD_OF_RETAINED_HIGHWATER"))
    results.append(run("advance",live,NONCE3,False,"JOURNAL_AHEAD_OF_RETAINED_HIGHWATER"))
    # Same journal + newer alleged highwater must fail closed.
    ahead=root/"ahead";shutil.copytree(baseline,ahead)
    (ahead/"highwater").write_text("9\n")
    results.append(run("inspect",ahead,success=False,expected="RETAINED_HIGHWATER_AHEAD_OF_JOURNAL"))
    # A partial byte write or corrupt CRC in the journal is never accepted.
    trunc=root/"truncated";shutil.copytree(baseline,trunc)
    with (trunc/"journal.bin").open("ab") as f:f.write(b"partial")
    results.append(run("inspect",trunc,success=False,expected="TRUNCATED_JOURNAL"))
    damaged=root/"damaged";shutil.copytree(baseline,damaged)
    raw=bytearray((damaged/"journal.bin").read_bytes());raw[28]^=1
    (damaged/"journal.bin").write_bytes(raw)
    results.append(run("inspect",damaged,success=False,expected="CRC_MISMATCH"))
    # Source-owned snapshot + highwater restored together is intrinsically
    # indistinguishable without an external monotonic reference. Retain the
    # admitted limitation explicitly, rather than fabricating detection.
    restored=root/"whole-owner-rollback";shutil.copytree(baseline,restored)
    results.append(run("inspect",restored,expected="SOURCE_OWNED_COUNTER_1_HOLD"))
    claim={"schema":"sapphon-275-native-process-restart-v1",
       "native_child_process_executions":results,
       "child_abort_observed":True,
       "partial_write_rejected":True,
       "stale_highwater_rejected":True,
       "nonce_replay_rejected":True,
       "whole_owner_controlled_state_rollback_detectable":False,
       "independently_authenticated_witnesses":0,
       "independent_custody":"UNVERIFIED",
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    out=pathlib.Path(sys.argv[2]) if len(sys.argv)>2 else None
    if out:
       out.parent.mkdir(parents=True,exist_ok=True)
       out.write_text(json.dumps(claim,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_275_NATIVE_PROCESS_EXIT_RESTART_PARTIAL_WRITE_COUNTER_HOLD",len(results))
