#!/usr/bin/env python3
"""SAPPHON-284 native transaction preparation, commit, crash, quarantine."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile,time
if len(sys.argv)<4:raise SystemExit("usage tests.py bin284 bin283 bin282 [evidence]")
B284,B283,B282=[pathlib.Path(p).resolve() for p in sys.argv[1:4]]
A="a"*64;B="b"*64;C="c"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest()
R1=hashlib.sha256(b"successor-receipt-B").hexdigest()
R2=hashlib.sha256(b"successor-receipt-C").hexdigest()
calls=[]
def run(binary,action,dir,*args,success=True,diagnostic=None,abort=None):
    e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
    e.pop("SAPPHON283_BARRIER",None)
    if abort:e["SAPPHON284_ABORT"]=abort
    p=subprocess.run([str(binary),action,str(dir),*map(str,args)],env=e,capture_output=True,text=True,timeout=25)
    out=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError((action,"EXIT",p.returncode,out))
    if diagnostic and diagnostic not in out:raise AssertionError((action,"DIAGNOSTIC",diagnostic,out))
    calls.append({"action":action,"abort":abort,"exit":p.returncode,"evidence":out[:300]})
    return p
def state(root,name):
    dir=root/name
    # Native 283 mutating enrollment requires the SAPPHON282 pinned lock.
    # Seed with pre-guard native writer (280-style) using 283? no: create lock
    # via a regular create and pin before the first 283 enrollment.
    dir.mkdir()
    (dir/"rotation.lock").write_bytes(b"")
    run(B282,"pin",dir,diagnostic="SOURCE_OWNED_LOCK_INODE_ANCHORED_HOLD")
    run(B283,"enroll",dir,A,R0,diagnostic="FENCED_SOURCE_OWNED_KEY_ENROLL_HOLD")
    return dir
def prepared(dir):
    run(B284,"prepare",dir,B283,A,B,R1,R0,
        diagnostic="SOURCE_OWNED_TRANSACTION_INTENT_SYNCED_HOLD")
    run(B284,"inspect",dir,B283,diagnostic="PREPARED_NOT_ATTEMPTED_HOLD")
with tempfile.TemporaryDirectory(prefix="sapphon284-") as temp:
    root=pathlib.Path(temp)
    good=state(root,"good");prepared(good)
    run(B284,"apply",good,B283,diagnostic="SOURCE_OWNED_TRANSACTION_ACK_SYNCED_HOLD")
    run(B284,"inspect",good,B283,diagnostic="SOURCE_OWNED_COMMIT_ACK_VERIFIED_NO_EXTERNAL_CUSTODY_HOLD")
    run(B284,"apply",good,B283,success=False,diagnostic="TRANSACTION_ALREADY_ACKNOWLEDGED")
    run(B284,"prepare",good,B283,B,C,R2,R1,success=False,diagnostic="INTENT_ALREADY_EXISTS")
    run(B283,"audit",good,diagnostic="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    no_row=state(root,"crash-before-writer");prepared(no_row)
    run(B284,"apply",no_row,B283,success=False,abort="after_attempt_before_writer")
    run(B284,"inspect",no_row,B283,diagnostic="UNCERTAIN_ATTEMPT_NO_ROW_QUARANTINE_HOLD")
    run(B284,"apply",no_row,B283,success=False,diagnostic="TRANSACTION_ATTEMPT_REPLAY_BLOCKED")
    run(B283,"audit",no_row,diagnostic="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    after=state(root,"crash-after-writer");prepared(after)
    run(B284,"apply",after,B283,success=False,abort="after_writer_before_ack")
    run(B284,"inspect",after,B283,diagnostic="UNCERTAIN_APPENDED_ROW_NO_ACK_QUARANTINE_HOLD")
    run(B284,"apply",after,B283,success=False,diagnostic="TRANSACTION_ATTEMPT_REPLAY_BLOCKED")
    run(B283,"audit",after,diagnostic="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    # A real child SAPPHON283 writer appends and fsyncs, then sits at an
    # after-write barrier while an uncooperative test process swaps the lock
    # path. The old inode stays locked, the new inode is a split-brain hazard.
    post=state(root,"inodeswap-postwrite");prepared(post)
    env=os.environ.copy();env["SAPPHON283_BARRIER"]="after_write"
    child=subprocess.Popen([str(B284),"apply",str(post),str(B283)],env=env,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    journal=post/"key-ledger.log"
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        if journal.read_bytes().count(b"\n")==2:break
        time.sleep(0.01)
    assert journal.read_bytes().count(b"\n")==2,"CHILD_DID_NOT_SYNC_ROW"
    lock=post/"rotation.lock";removed=post/"rotation.lock.displaced"
    lock.rename(removed);lock.write_bytes(b"replacement-lock")
    stdout,stderr=child.communicate(timeout=15)
    assert child.returncode!=0 and "WRITER_EXIT_UNCERTAIN_QUARANTINE" in stderr,(stdout,stderr)
    calls.append({"action":"postwrite-path-swap","exit":child.returncode,"evidence":stderr[:350]})
    run(B284,"inspect",post,B283,diagnostic="UNCERTAIN_APPENDED_ROW_NO_ACK_QUARANTINE_HOLD")
    run(B284,"apply",post,B283,success=False,diagnostic="TRANSACTION_ATTEMPT_REPLAY_BLOCKED")
    assert (post/"transaction.ack").exists() is False
    # Restoring the original inode does not turn uncertainty into a commit
    # acknowledgment, and cannot authorize recovery.
    lock.unlink();removed.rename(lock)
    run(B284,"inspect",post,B283,diagnostic="UNCERTAIN_APPENDED_ROW_NO_ACK_QUARANTINE_HOLD")
    # An adversarially altered intent remains visible and rejected.
    tamper=state(root,"intent-substitution");prepared(tamper)
    p=tamper/"transaction.intent";before=p.read_text();fields=before.strip().split("|");fields[-1]="f"*64
    p.write_text("|".join(fields)+"\\n")
    run(B284,"apply",tamper,B283,success=False,diagnostic="INTENT_ANCESTOR_NOT_PRESENT")
    # Previous expression may match unrelated bytes; independently assert
    # the forged target was not appended.
    run(B283,"audit",tamper,diagnostic="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    output={"schema":"sapphon-284-native-crash-consistent-intent-v1",
        "native_os_process_diagnostics":calls,
        "synchronized_prepare_and_attempt_marker":True,
        "confirmed_commit_has_exact_ack":True,
        "crash_before_writer_quarantined_without_row":True,
        "crash_after_writer_quarantined_with_appended_row":True,
        "postwrite_inode_swap_quarantined_with_appended_row":True,
        "uncertain_attempt_replay_rejected":True,
        "postwrite_durable_row_not_silently_deleted":True,
        "external_durable_intent_authenticated":False,
        "outside_writer_bypassing_protocol_prevented":False,
        "power_loss_durability_proven":False,
        "independently_authenticated_witnesses":0,
        "independent_admission":"DENY",
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>4:
       dest=pathlib.Path(sys.argv[4]);dest.parent.mkdir(parents=True,exist_ok=True)
       dest.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_284_NATIVE_INTENT_ACK_CRASH_POSTWRITE_UNCERTAINTY_HOLD",len(calls))
