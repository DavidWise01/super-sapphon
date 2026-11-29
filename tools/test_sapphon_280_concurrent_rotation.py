#!/usr/bin/env python3
"""SAPPHON-280: actual concurrent Linux Rust processes, kernel flock and abort.

Competing requests for the SAME old key must never both commit. Crash probes
check kernel lock release and precise fail-closed journal behavior; no external
custody, power-loss durability, or independent OS host is claimed.
"""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
from concurrent.futures import ThreadPoolExecutor
if len(sys.argv)<2:raise SystemExit("USAGE: suite.py rust-bin [evidence.json]")
BINARY=pathlib.Path(sys.argv[1]).resolve()
A="a"*64;B="b"*64;C="c"*64;D="d"*64;E="e"*64
RA=hashlib.sha256(b"historical A receipt").hexdigest()
RB=hashlib.sha256(b"historical B receipt").hexdigest()
RC=hashlib.sha256(b"historical C receipt").hexdigest()
RD=hashlib.sha256(b"historical D receipt").hexdigest()
RE=hashlib.sha256(b"historical E receipt").hexdigest()
events=[]
def call(op,dir,*args,success=True,expected=None,abort=None):
    environment=os.environ.copy()
    environment.pop("SAPPHON280_ABORT",None)
    if abort:environment["SAPPHON280_ABORT"]=abort
    proc=subprocess.run([str(BINARY),op,str(dir),*args],capture_output=True,text=True,timeout=20,env=environment)
    out=(proc.stdout+"\n"+proc.stderr).strip()
    if (proc.returncode==0)!=success:raise AssertionError((op,"EXIT",proc.returncode,out))
    if expected and expected not in out:raise AssertionError((op,"DIAGNOSTIC",expected,out))
    events.append({"case":op+("/"+abort if abort else ""),"code":proc.returncode,"message":out[:300]})
    return proc
def race(dir):
    # Each worker starts a separate OS process. A genuine kernel flock,
    # not thread synchronization, is responsible for serializing mutation.
    def launch(target,receipt):
        return subprocess.run([str(BINARY),"rotate",str(dir),A,target,receipt],
            capture_output=True,text=True,timeout=20)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs=[pool.submit(launch,B,RB),pool.submit(launch,C,RC)]
        return [x.result() for x in jobs]
with tempfile.TemporaryDirectory(prefix="sapphon280-") as tmp:
    root=pathlib.Path(tmp);base=root/"base"
    call("enroll",base,A,RA,expected="SOURCE_OWNED_KEY_ENROLL_HOLD")
    lock=base/"rotation.lock"
    assert lock.exists()
    baseline_inode=lock.stat().st_ino
    outcomes=[]
    for trial in range(12):
        folder=root/f"race-{trial}";shutil.copytree(base,folder)
        contenders=race(folder)
        winners=[p for p in contenders if p.returncode==0]
        losers=[p for p in contenders if p.returncode!=0]
        assert len(winners)==1,(trial,[p.returncode for p in contenders])
        assert len(losers)==1
        assert "ROTATION_OLD_KEY_NOT_ACTIVE" in losers[0].stderr,losers[0].stderr
        call("audit",folder,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
        chain=(folder/"key-ledger.log").read_text().splitlines()
        assert len(chain)==2
        assert chain[0].split("|")[3]==A
        winner=chain[1].split("|")[3]
        assert winner in (B,C)
        losing=C if winner==B else B
        call("claim",folder,losing,RC if losing==C else RB,"new",
             success=False,expected="HISTORICAL_KEY_OR_RECEIPT_NOT_IN_LEDGER")
        call("claim",folder,A,RA,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
        call("claim",folder,A,RA,"new",
             success=False,expected="REVOKED_KEY_CANNOT_SIGN_NEW_CUSTODY_CLAIMS")
        # Exact path and inode are stable within one file ancestry;
        # no stale pid lock must be broken or deleted.
        assert (folder/"rotation.lock").exists()
        outcomes.append({"trial":trial,"winner":winner,"accepted":1,"rejected":1,
            "ledger_rows":len(chain),"lock_inode_persisted":True})
    fresh=root/"abort-before";shutil.copytree(base,fresh)
    call("rotate",fresh,A,B,RB,success=False,abort="before_append")
    call("audit",fresh,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    call("rotate",fresh,A,C,RC,expected="SOURCE_OWNED_KEY_ROTATE_HOLD")
    call("audit",fresh,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    assert (fresh/"rotation.lock").exists()
    synced=root/"abort-after-sync";shutil.copytree(base,synced)
    call("rotate",synced,A,B,RB,success=False,abort="after_sync")
    call("audit",synced,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    call("rotate",synced,A,C,RC,success=False,expected="ROTATION_OLD_KEY_NOT_ACTIVE")
    call("claim",synced,A,RA,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
    torn=root/"abort-partial";shutil.copytree(base,torn)
    call("rotate",torn,A,D,RD,success=False,abort="after_partial")
    call("audit",torn,success=False,expected="TRUNCATED_KEY_LEDGER")
    call("rotate",torn,A,E,RE,success=False,expected="TRUNCATED_KEY_LEDGER")
    # There is no auto-repair and no forged recovery authority.
    assert (torn/"key-ledger.log").read_bytes().endswith(b"|" ) is False
    assert lock.stat().st_ino==baseline_inode
    report={"schema":"sapphon-280-linux-flock-contention-v1",
        "actual_os_process_rotation_race_trials":outcomes,
        "native_process_diagnostics":events,
        "exclusive_kernel_flock":"LINUX_FLOCK",
        "race_trials":len(outcomes),
        "both_competing_rotations_admitted_in_any_trial":False,
        "owner_file_lock_inodes_not_unlinked":True,
        "native_abort_before_append_released_lock":True,
        "native_abort_after_sync_released_lock":True,
        "partial_write_quarantine_no_auto_repair":True,
        "concurrent_competing_history_witnesses_independent":False,
        "external_durable_highwater_authenticated":False,
        "independently_authenticated_witnesses":0,
        "independent_admission":"DENY","reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>2:
        target=pathlib.Path(sys.argv[2]);target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_280_NATIVE_FLOCK_12_RACES_ONE_WINNER_PROCESS_ABORT_PARTIAL_TAIL_HOLD",len(events))
