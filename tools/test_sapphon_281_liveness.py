#!/usr/bin/env python3
"""SAPPHON-281: live Linux PID liveness, actual flock owner death and fencing.

The lock inode, not /proc or writable PID metadata, controls admission.
No independent host, externally durable state or third-party custody exists.
"""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
from concurrent.futures import ThreadPoolExecutor
if len(sys.argv)<3:raise SystemExit("USAGE: tests.py rust281 rust280 [json]")
B281=pathlib.Path(sys.argv[1]).resolve()
B280=pathlib.Path(sys.argv[2]).resolve()
A="a"*64;B="b"*64;C="c"*64
RA=hashlib.sha256(b"initial283").hexdigest()
RB=hashlib.sha256(b"new-key-B").hexdigest()
RC=hashlib.sha256(b"new-key-C").hexdigest()
logs=[]
def run(binary,op,dir,*args,success=True,contains=None):
    c=[str(binary),op,str(dir),*map(str,args)]
    p=subprocess.run(c,capture_output=True,text=True,timeout=15)
    output=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError((c,p.returncode,output))
    if contains and contains not in output:raise AssertionError((c,contains,output))
    logs.append({"op":op,"code":p.returncode,"stdout_stderr":output[:300]})
    return output
with tempfile.TemporaryDirectory(prefix="sapphon281-") as tmp:
    root=pathlib.Path(tmp);dir=root/"live"
    run(B280,"enroll",dir,A,RA,contains="SOURCE_OWNED_KEY_ENROLL_HOLD")
    lock=dir/"rotation.lock";inode=lock.stat().st_ino
    result=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_ABSENT" in result
    # Hold lock in a different real OS process, with live birthtime metadata.
    holder=subprocess.Popen([str(B281),"hold-delay",str(dir),"1400"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    ready=holder.stdout.readline().strip()
    assert ready=="KERNEL_FLOCK_ACQUIRED_PROCESS_LIVE",ready
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_BUSY_NO_ADMISSION")
    assert "OWNER_METADATA_PROCESS_EXISTS_UNTRUSTED" in output,output
    # Forge PID/birth token while kernel lock remains active. It MUST NOT
    # change the kernel exclusion decision.
    owner=dir/"rotation-owner.observed"
    correct=owner.read_text()
    pieces=correct.strip().split("|")
    owner.write_text(f"SAPPHON281|{pieces[1]}|0\n")
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_BUSY_NO_ADMISSION")
    assert "OWNER_METADATA_PID_REUSED_OR_BIRTH_MISMATCH" in output
    owner.write_text("SAPPHON281|4294967295|1\n")
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_BUSY_NO_ADMISSION")
    assert "OWNER_METADATA_PID_NOT_LIVE" in output
    holder.terminate();holder.wait(timeout=8)
    # Kernel releases the dead process's lock without deleting the inode.
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_PID_NOT_LIVE" in output
    assert lock.stat().st_ino==inode
    owner.write_text(correct)
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_PID_NOT_LIVE" in output
    # A fresh holder aborts while owning flock. Its diagnostic record can
    # claim a live process briefly, but cannot keep the lock active.
    abort=subprocess.Popen([str(B281),"hold-abort",str(dir)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    assert abort.stdout.readline().strip()=="KERNEL_FLOCK_ACQUIRED_PROCESS_LIVE"
    assert abort.wait(timeout=8)!=0
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_PID_NOT_LIVE" in output
    # PID metadata is malformed: no admission is conferred or withheld by it.
    owner.write_text("truncated")
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_TRUNCATED_UNTRUSTED" in output
    owner.write_text("bogus|1|2\n")
    output=run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert "OWNER_METADATA_SCHEMA_UNTRUSTED" in output
    # Rotate competitors only AFTER the kernel has actually released its
    # active holder. Exactly one source-owned successor can be admitted.
    def contender(pin,receipt):
        return subprocess.run([str(B280),"rotate",str(dir),A,pin,receipt],capture_output=True,text=True,timeout=15)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(contender,B,RB),pool.submit(contender,C,RC)]
        trials=[f.result() for f in futures]
    assert sum(p.returncode==0 for p in trials)==1
    assert sum(p.returncode!=0 for p in trials)==1
    assert "ROTATION_OLD_KEY_NOT_ACTIVE" in next(p.stderr for p in trials if p.returncode!=0)
    run(B280,"audit",dir,contains="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    run(B281,"probe",dir,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert lock.stat().st_ino==inode
    # Owner process metadata is no authenticated UTC or durable external proof.
    results={"schema":"sapphon-281-native-pid-liveness-anti-stale-lock-v1",
       "native_process_observations":logs,
       "lock_inode_before_after":inode,
       "live_holder_kernel_lock_busy_verified":True,
       "forged_pid_birth_never_granted_ownership":True,
       "nonexistent_pid_cannot_override_busy_lock":True,
       "actual_terminated_holder_released_flock":True,
       "actual_native_abort_released_flock":True,
       "malformed_pid_metadata_not_authority":True,
       "two_post_crash_contenders_single_winner":True,
       "kernel_lockfile_never_unlinked":True,
       "external_process_liveness_attestation":False,
       "authenticated_utc":False,
       "independently_authenticated_witnesses":0,
       "independent_admission":"DENY","reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>3:
        target=pathlib.Path(sys.argv[3]);target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(json.dumps(results,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_281_LIVE_FLOCK_PID_BIRTHTIME_STALE_METADATA_ABORT_ONE_ROTATION_HOLD",len(logs))
