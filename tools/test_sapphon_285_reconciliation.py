#!/usr/bin/env python3
"""SAPPHON-285: native read-only reconciliation of actual 284 crash states."""
import hashlib,os,pathlib,subprocess,sys,tempfile,json
if len(sys.argv)<5:raise SystemExit("usage: test.py bin285 bin284 bin283 bin282 [output]")
B285,B284,B283,B282=[pathlib.Path(p).resolve() for p in sys.argv[1:5]]
A="a"*64;B="b"*64;C="c"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest()
R1=hashlib.sha256(b"successor-receipt-B").hexdigest()
R2=hashlib.sha256(b"successor-receipt-C").hexdigest()
results=[]
def run(binary,op,d,*args,success=True,env=None):
    e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
    if env:e.update(env)
    p=subprocess.run([str(binary),op,str(d),*map(str,args)],env=e,capture_output=True,text=True,timeout=25)
    if (p.returncode==0)!=success:raise AssertionError((op,p.returncode,p.stdout,p.stderr))
    return p
def state(root,name):
    d=root/name;d.mkdir()
    (d/"rotation.lock").write_bytes(b"")
    run(B282,"pin",d)
    run(B283,"enroll",d,A,R0)
    run(B284,"prepare",d,B283,A,B,R1,R0)
    return d
def snapshot(d):
    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
def audit(d,classification,exit_code=0):
    before=snapshot(d)
    p=run(B285,"audit",d,B283,success=exit_code==0)
    assert p.returncode==exit_code,(p.stdout,p.stderr)
    assert "class="+classification+"|" in p.stdout,(classification,p.stdout)
    assert "quarantine=HOLD" in p.stdout and "recovery_authorized=false" in p.stdout
    assert "independent_admission=DENY" in p.stdout
    assert not (d/"transaction.ack").exists() or classification in ("ACK_CONFIRMED","INDETERMINATE")
    after=snapshot(d)
    assert before==after,("READ_ONLY_VIOLATION",before,after)
    results.append({"case":d.name,"classification":classification,"read_only":True,"row_count":(d/"key-ledger.log").read_bytes().count(b"\n"),"evidence":p.stdout.strip()})
with tempfile.TemporaryDirectory(prefix="sapphon285-") as t:
    root=pathlib.Path(t)
    prepared=state(root,"prepared");audit(prepared,"PREPARED")
    no_row=state(root,"no-row")
    run(B284,"apply",no_row,B283,success=False,env={"SAPPHON284_ABORT":"after_attempt_before_writer"})
    audit(no_row,"NO_ROW")
    matched=state(root,"matched-row")
    run(B284,"apply",matched,B283,success=False,env={"SAPPHON284_ABORT":"after_writer_before_ack"})
    audit(matched,"MATCHED_ROW")
    assert not (matched/"transaction.ack").exists()
    confirmed=state(root,"ack-confirmed")
    run(B284,"apply",confirmed,B283)
    audit(confirmed,"ACK_CONFIRMED")
    conflict=state(root,"conflict")
    run(B284,"apply",conflict,B283,success=False,env={"SAPPHON284_ABORT":"after_attempt_before_writer"})
    run(B283,"rotate",conflict,A,C,R2)
    audit(conflict,"CONFLICT")
    invalid=state(root,"invalid-ack")
    run(B284,"apply",invalid,B283,success=False,env={"SAPPHON284_ABORT":"after_writer_before_ack"})
    (invalid/"transaction.ack").write_text("SAPPHON284ACK|1|"+"f"*64+"|"+"f"*64+"\n")
    audit(invalid,"INDETERMINATE",2)
    tamper=state(root,"corrupt-ledger")
    with (tamper/"key-ledger.log").open("a") as f:f.write("truncated")
    audit(tamper,"INDETERMINATE",2)
    missing=state(root,"missing-lock")
    (missing/"intent.lock").unlink()
    audit(missing,"INDETERMINATE",2)
    assert not (missing/"intent.lock").exists()
    report={"schema":"sapphon-285-recovery-audit-v1","cases":results,"recovery_authorized":False,
        "lock_cleared":False,"independent_witnesses":0,"independent_admission":"DENY",
        "winner":"NONE","decision":"HOLD","external_custody_verified":False}
    if len(sys.argv)>5:
        p=pathlib.Path(sys.argv[5]);p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("SAPPHON_285_NATIVE_READ_ONLY_RECONCILIATION_HOLD",len(results))
