#!/usr/bin/env python3
"""SAPPHON-282 live inode replacement and detached kernel-lock split brain.

Shows the SAPPHON-281 path-only probe can accept a replacement inode while
the original inode is locked. SAPPHON-282 pinned guards deny the new inode
and detect replacement when the original lock holder resumes.
"""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("USAGE: tests.py bin282 bin281 bin280 [out]")
B282,B281,B280=[pathlib.Path(s).resolve() for s in sys.argv[1:4]]
A="a"*64
RA=hashlib.sha256(b"sapphon282-genesis").hexdigest()
events=[]
def run(binary,op,dir,*extra,success=True,contains=None):
    p=subprocess.run([str(binary),op,str(dir),*map(str,extra)],capture_output=True,text=True,timeout=20)
    output=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError((binary.name,op,p.returncode,output))
    if contains and contains not in output:raise AssertionError((binary.name,op,contains,output))
    events.append({"binary":binary.name,"operation":op,"exit":p.returncode,"evidence":output[:320]})
    return p
with tempfile.TemporaryDirectory(prefix="sapphon282-") as tmp:
    root=pathlib.Path(tmp)
    state=root/"live"
    run(B280,"enroll",state,A,RA,contains="SOURCE_OWNED_KEY_ENROLL_HOLD")
    run(B282,"pin",state,contains="SOURCE_OWNED_LOCK_INODE_ANCHORED_HOLD")
    run(B282,"verify",state,contains="LOCK_FD_AND_PATH_PINNED_SOURCE_OWNED_HOLD")
    pin=state/"rotation-inode.anchor"
    original=state/"rotation.lock"
    pinned_inode=original.stat().st_ino
    assert pin.exists()
    # Native holder locks original inode and signals its acquisition.
    holder=subprocess.Popen([str(B282),"hold",str(state),"1700"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    ready=holder.stdout.readline().strip()
    assert ready=="PINNED_INODE_FLOCK_HELD",ready
    run(B282,"probe",state,contains="PINNED_INODE_KERNEL_LOCK_BUSY_HOLD")
    displaced=state/"rotation.lock.displaced"
    os.rename(original,displaced)
    original.write_bytes(b"replacement-inode")
    different_inode=original.stat().st_ino
    assert different_inode!=pinned_inode
    # 281's path-only lock diagnostic would now see a FREE lock on inode B:
    # this explicitly demonstrates split-brain risk; it must never be
    # mistaken for a safety certification of SAPPHON-280.
    out=run(B281,"probe",state,contains="KERNEL_LOCK_FREE_SOURCE_OWNED_HOLD")
    assert out.returncode==0
    run(B282,"probe",state,success=False,contains="LOCK_FD_NOT_PINNED_INODE")
    run(B282,"verify",state,success=False,contains="LOCK_FD_NOT_PINNED_INODE")
    stdout,stderr=holder.communicate(timeout=10)
    assert holder.returncode!=0,(holder.returncode,stdout,stderr)
    assert "LOCK_PATH_INODE_SUBSTITUTED_HOLD" in stderr,stderr
    events.append({"binary":"sapphon-282","operation":"holder-after-inode-swap",
          "exit":holder.returncode,"evidence":stderr.strip()})
    assert displaced.stat().st_ino==pinned_inode
    # Under an inode swap and old owner lock, the new 280 writer could
    # acquire the replacement file's independent kernel flock. The pinned
    # guard prevents source-owned qualifying access to that new path.
    # Conservatively restore original inode before proceeding.
    original.unlink()
    os.rename(displaced,original)
    assert original.stat().st_ino==pinned_inode
    run(B282,"verify",state,contains="LOCK_FD_AND_PATH_PINNED_SOURCE_OWNED_HOLD")
    # Crash releases the proper original kernel lock. Inode remains pinned.
    crash=subprocess.Popen([str(B282),"hold-abort",str(state),"0"],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    assert crash.stdout.readline().strip()=="PINNED_INODE_FLOCK_HELD"
    assert crash.wait(timeout=10)!=0
    run(B282,"probe",state,contains="PINNED_INODE_KERNEL_LOCK_FREE_HOLD")
    # Re-enrollment/anchor overwrite does not reset trusted identity.
    run(B282,"pin",state,success=False,contains="INODE_ANCHOR_EXISTS_OR_CREATE_DENIED")
    # Symlink instead of inode: no silent following.
    symlink=root/"symlink";shutil.copytree(state,symlink)
    (symlink/"rotation.lock").unlink()
    os.symlink(state/"rotation.lock",symlink/"rotation.lock")
    run(B282,"verify",symlink,success=False,contains="LOCK_OPEN_REJECTED")
    # Editing the anchor is itself source-owned and detectable if path
    # remains unchanged, but not externally protected from coordinated edit.
    corrupted=root/"corrupt-anchor";shutil.copytree(state,corrupted)
    (corrupted/"rotation-inode.anchor").write_text("SAPPHON282|1|1\n")
    run(B282,"verify",corrupted,success=False,contains="LOCK_FD_NOT_PINNED_INODE")
    incomplete=root/"truncated-anchor";shutil.copytree(state,incomplete)
    (incomplete/"rotation-inode.anchor").write_text("SAPPHON282|1")
    run(B282,"verify",incomplete,success=False,contains="INODE_ANCHOR_TRUNCATED")
    # Same inode but different path in a copied directory is not portable:
    # the anchor must be re-enrolled for this new filesystem identity.
    relocated=root/"copy";shutil.copytree(state,relocated)
    run(B282,"verify",relocated,success=False,contains="LOCK_FD_NOT_PINNED_INODE")
    report={"schema":"sapphon-282-lock-inode-substitution-v1",
       "native_os_process_evidence":events,
       "original_inode":pinned_inode,"replacement_inode":different_inode,
       "observed_path_only_split_brain_risk":True,
       "path_only_probe_observed_false_free":True,
       "pinned_probe_rejected_substituted_inode":True,
       "old_holder_detected_mismatched_path":True,
       "original_lock_inode_restored":True,
       "actual_crash_released_original_lock":True,
       "symlink_guard_rejected":True,
       "owner_anchor_substitution_detected":True,
       "cross_host_inode_anchor_portable":False,
       "path_swap_between_checks_undetectable_without_kernel_path_control":True,
       "malicious_owner_can_change_anchor_and_path_together":True,
       "independently_authenticated_witnesses":0,
       "independent_custody":"UNVERIFIED",
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>4:
       path=pathlib.Path(sys.argv[4]);path.parent.mkdir(parents=True,exist_ok=True)
       path.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_282_REAL_INODE_SWAP_SPLIT_BRAIN_OBSERVED_PINNED_VERIFIER_HOLD",len(events))
