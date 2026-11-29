#!/usr/bin/env python3
"""SAPPHON-283 real integrated inode-guarded rotation tests."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
from concurrent.futures import ThreadPoolExecutor
if len(sys.argv)<4:raise SystemExit("USAGE: suite bin283 bin282 bin280 [output]")
B283,B282,B280=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
A="a"*64;B="b"*64;C="c"*64
R0=hashlib.sha256(b"initial-receipt").hexdigest()
R1=hashlib.sha256(b"receipt-B").hexdigest()
R2=hashlib.sha256(b"receipt-C").hexdigest()
observations=[]
def call(bin,op,dir,*args,success=True,expected=None):
    p=subprocess.run([str(bin),op,str(dir),*map(str,args)],capture_output=True,text=True,timeout=20)
    output=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError((op,p.returncode,output))
    if expected and expected not in output:raise AssertionError((op,expected,output))
    observations.append({"operation":op,"exit":p.returncode,"detail":output[:250]})
    return p
def setup(dir):
    call(B280,"enroll",dir,A,R0,expected="SOURCE_OWNED_KEY_ENROLL_HOLD")
    call(B282,"pin",dir,expected="SOURCE_OWNED_LOCK_INODE_ANCHORED_HOLD")
def spawn(dir,stage):
    env=os.environ.copy();env["SAPPHON283_BARRIER"]=stage
    p=subprocess.Popen([str(B283),"rotate",str(dir),A,B,R1],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
    line=p.stdout.readline().strip()
    assert line=="FENCED_WRITER_BARRIER_"+stage,(stage,line,p.poll())
    return p
def replace(dir):
    path=dir/"rotation.lock";displaced=dir/"rotation.lock.old"
    original=path.stat().st_ino
    path.rename(displaced)
    path.write_bytes(b"new inode")
    assert path.stat().st_ino!=original
    return displaced
def restore(dir,displaced):
    path=dir/"rotation.lock";path.unlink();displaced.rename(path)
with tempfile.TemporaryDirectory(prefix="sapphon283-") as temp:
    root=pathlib.Path(temp)
    normal=root/"normal";setup(normal)
    call(B283,"rotate",normal,A,B,R1,expected="FENCED_SOURCE_OWNED_KEY_ROTATE_HOLD")
    call(B283,"audit",normal,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    call(B283,"claim",normal,A,R0,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
    call(B283,"rotate",normal,A,C,R2,success=False,expected="ROTATION_OLD_KEY_NOT_ACTIVE")
    # Before admission: replacement inode has no authority even if free.
    before=root/"before-admission";setup(before)
    displaced=replace(before)
    call(B283,"rotate",before,A,B,R1,success=False,expected="FENCED_LOCK_FD_NOT_PINNED_INODE")
    call(B280,"audit",before,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    restore(before,displaced)
    # While actively holding original kernel lock: after-lock barrier detects
    # replacement before constructing/writing the successor record.
    during=root/"while-locked";setup(during)
    p=spawn(during,"after_lock");displaced=replace(during)
    stdout,stderr=p.communicate(timeout=10)
    assert p.returncode!=0 and "FENCED_LOCK_PATH_REPLACED_HOLD" in stderr,(stdout,stderr)
    call(B280,"audit",during,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    restore(during,displaced)
    # Immediately before append (after validation): replacement must be
    # rejected without modifying journal rows.
    pre=root/"before-write";setup(pre)
    p=spawn(pre,"before_write");displaced=replace(pre)
    _,stderr=p.communicate(timeout=10)
    assert p.returncode!=0 and "FENCED_LOCK_PATH_REPLACED_HOLD" in stderr,stderr
    call(B280,"audit",pre,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    restore(pre,displaced)
    # Immediately after write: path mismatch is detected too late to undo
    # a durably appended record. Retain this crucial negative boundary.
    post=root/"after-write";setup(post)
    p=spawn(post,"after_write");displaced=replace(post)
    _,stderr=p.communicate(timeout=10)
    assert p.returncode!=0 and "FENCED_LOCK_PATH_REPLACED_HOLD" in stderr,stderr
    call(B280,"audit",post,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    restore(post,displaced)
    # Compliant native writers serialize on the same pinned inode.
    races=[]
    for i in range(8):
        d=root/f"race-{i}";setup(d)
        def run_new(key,receipt):
            return subprocess.run([str(B283),"rotate",str(d),A,key,receipt],
                capture_output=True,text=True,timeout=20)
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut=[pool.submit(run_new,B,R1),pool.submit(run_new,C,R2)]
            outcomes=[x.result() for x in fut]
        assert sum(x.returncode==0 for x in outcomes)==1
        assert "ROTATION_OLD_KEY_NOT_ACTIVE" in next(x.stderr for x in outcomes if x.returncode!=0)
        call(B283,"audit",d,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
        races.append({"trial":i,"admitted":1,"rejected":1})
    out={"schema":"sapphon-283-integrated-inode-fenced-writer-v1",
         "native_process_evidence":observations,"native_two_writer_races":races,
         "replacement_before_admission_denied":True,
         "replacement_while_holding_lock_denied_prewrite":True,
         "replacement_before_commit_denied_prewrite":True,
         "postwrite_replacement_detected_after_mutation":True,
         "afterwrite_row_remained_durably_appended":True,
         "exclusion_against_uncooperative_path_mutator_proven":False,
         "whole_anchor_and_path_substitution_detectable":False,
         "cross_check_toctou_race_eliminated":False,
         "independently_authenticated_witnesses":0,
         "independent_admission":"DENY","reconciliation":"NO_WINNER_SELECTED",
         "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>4:
       dest=pathlib.Path(sys.argv[4]);dest.parent.mkdir(parents=True,exist_ok=True)
       dest.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_283_NATIVE_PINNED_WRITER_PREWRITE_BLOCK_POSTWRITE_DETECTED_8_RACES_HOLD",len(observations))
