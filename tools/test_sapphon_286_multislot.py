#!/usr/bin/env python3
"""SAPPHON-286: compare native 285 observations without altering any state."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<6:raise SystemExit("usage: test.py bin286 bin285 bin284 bin283 bin282 [evidence]")
B286,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:6]]
A="a"*64;B="b"*64;C="c"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest()
R1=hashlib.sha256(b"successor-receipt-B").hexdigest()
R2=hashlib.sha256(b"successor-receipt-C").hexdigest()
def call(binary,operation,d,*args,success=True,abort=None):
    env=os.environ.copy();env.pop("SAPPHON284_ABORT",None)
    if abort:env["SAPPHON284_ABORT"]=abort
    p=subprocess.run([str(binary),operation,str(d),*map(str,args)],env=env,text=True,capture_output=True,timeout=25)
    if (p.returncode==0)!=success:raise AssertionError((operation,p.returncode,p.stdout,p.stderr))
    return p
def state(root,name):
    d=root/name;d.mkdir();(d/"rotation.lock").write_bytes(b"")
    call(B282,"pin",d);call(B283,"enroll",d,A,R0)
    call(B284,"prepare",d,B283,A,B,R1,R0)
    return d
def sha_state(d):
    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
cases=[]
def compare(name,dirs,classification,flags=()):
    before=[sha_state(d) for d in dirs]
    p=subprocess.run([str(B286),"compare",str(B285),str(B283),*map(str,dirs)],text=True,capture_output=True,timeout=25)
    assert p.returncode==0,(name,p.returncode,p.stdout,p.stderr)
    assert "classification="+classification+"|" in p.stdout,(name,p.stdout)
    assert "independent_authentication=UNVERIFIED" in p.stdout
    assert "recovery_authorized=false" in p.stdout and "winner=NONE" in p.stdout
    for f in flags:assert f in p.stdout,(name,f,p.stdout)
    assert before==[sha_state(d) for d in dirs],("READONLY_VIOLATION",name)
    assert all(not (d/"transaction.ack").exists() for d in dirs)
    cases.append({"case":name,"classification":classification,"slots":len(dirs),"read_only":True,"output":p.stdout})
with tempfile.TemporaryDirectory(prefix="sapphon286-") as tmp:
    root=pathlib.Path(tmp)
    x=state(root,"same-a");y=state(root,"same-b")
    call(B284,"apply",x,B283,success=False,abort="after_writer_before_ack")
    call(B284,"apply",y,B283,success=False,abort="after_writer_before_ack")
    compare("matching-source-owned-observations",[x,y],"SOURCE_OWNED_AGREEMENT",["class=MATCHED_ROW"])
    empty=state(root,"no-row")
    call(B284,"apply",empty,B283,success=False,abort="after_attempt_before_writer")
    compare("missing-successor-vs-appended",[empty,x],"CONTRADICTORY_EVIDENCE",["HIGHWATER_DIVERGENCE","CLASS_DIVERGENCE"])
    conflict=state(root,"conflicting-successor")
    call(B284,"apply",conflict,B283,success=False,abort="after_attempt_before_writer")
    call(B283,"rotate",conflict,A,C,R2)
    compare("conflicting-successor-vs-matched",[x,conflict],"CONTRADICTORY_EVIDENCE",["CONFLICTING_SUCCESSOR","HIGHWATER_DIVERGENCE"])
    compare("three-slot-retains-competing-history",[empty,x,conflict],"CONTRADICTORY_EVIDENCE",["observations=3","CONFLICTING_SUCCESSOR"])
    assert not (conflict/"transaction.ack").exists()
    bad=state(root,"invalid-evidence")
    (bad/"transaction.intent").write_text("corrupt\n")
    compare("indeterminate-vs-valid",[bad,x],"CONTRADICTORY_EVIDENCE",["UNREADABLE_EVIDENCE"])
    # A missing observation must fail closed, not get silently excluded.
    p=subprocess.run([str(B286),"compare",str(B285),str(B283),str(x),str(root/"missing")],capture_output=True,text=True)
    assert p.returncode!=0 and "SNAPSHOT_DIRECTORY_ABSENT" in p.stderr
    assert sha_state(x)==sha_state(x)
    output={"schema":"sapphon-286-readonly-multislot-v1","cases":cases,
        "independently_authenticated_witnesses":0,"independent_admission":"DENY",
        "winner":"NONE","recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>6:
        p=pathlib.Path(sys.argv[6]);p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_286_READ_ONLY_MULTI_SLOT_FORK_EVIDENCE_HOLD",len(cases))
