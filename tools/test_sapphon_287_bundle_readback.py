#!/usr/bin/env python3
"""SAPPHON-287 native deterministic bundle, readback, tamper, divergence."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<6:raise SystemExit("usage: test.py bin287 bin285 bin284 bin283 bin282 [output]")
B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:6]]
A="a"*64;B="b"*64;C="c"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest();R2=hashlib.sha256(b"successor-C").hexdigest()
def cmd(binary,action,*args,success=True,abort=None):
    e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
    if abort:e["SAPPHON284_ABORT"]=abort
    p=subprocess.run([str(binary),action,*map(str,args)],capture_output=True,text=True,env=e,timeout=25)
    if (p.returncode==0)!=success:raise AssertionError((action,p.returncode,p.stdout,p.stderr))
    return p
def state(root,label,kind):
    d=root/label;d.mkdir();(d/"rotation.lock").write_bytes(b"")
    cmd(B282,"pin",d);cmd(B283,"enroll",d,A,R0);cmd(B284,"prepare",d,B283,A,B,R1,R0)
    if kind=="matching":cmd(B284,"apply",d,B283,success=False,abort="after_writer_before_ack")
    if kind=="no_row":cmd(B284,"apply",d,B283,success=False,abort="after_attempt_before_writer")
    if kind=="conflict":
        cmd(B284,"apply",d,B283,success=False,abort="after_attempt_before_writer")
        cmd(B283,"rotate",d,A,C,R2)
    return d
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
cases=[]
with tempfile.TemporaryDirectory(prefix="sapphon287-") as tmp:
    root=pathlib.Path(tmp)
    x=state(root,"match","matching");y=state(root,"no_row","no_row");z=state(root,"conflict","conflict")
    baseline=[snapshot(d) for d in (x,y,z)]
    paths=[]
    for label,d in (("alpha",x),("beta",y),("gamma",z)):
        p=cmd(B287,"capture",label,d,B285,B283,"stdout")
        assert "SAPPHON287|1|" in p.stdout and "BUNDLE_SHA256|" in p.stdout
        path=root/(label+".bundle");path.write_text(p.stdout)
        paths.append(path)
        readback=cmd(B287,"verify",path,label,d,B285,B283)
        assert "readback=EXACT" in readback.stdout
        assert cmd(B287,"capture",label,d,B285,B283,"stdout").stdout==p.stdout
        cases.append({"label":label,"exact_readback":True,"bundle_sha256":hashlib.sha256(p.stdout.encode()).hexdigest()})
    assert "DIVERGENT_RETAIN_BOTH" in cmd(B287,"compare",paths[0],paths[1]).stdout
    assert "DIVERGENT_RETAIN_BOTH" in cmd(B287,"compare",paths[0],paths[2]).stdout
    assert "EXACT_SOURCE_OWNED" in cmd(B287,"compare",paths[0],paths[0]).stdout
    assert baseline==[snapshot(d) for d in (x,y,z)],"SOURCE_STATE_MUTATED_BY_CAPTURE"
    # A valid self-consistent bundle is still only source-owned; no external identity proof.
    tampered=root/"tampered.bundle"
    tampered.write_text(paths[0].read_text().replace("FILE|transaction.intent|","FILE|transaction.intent|1",1))
    assert "BUNDLE_SHA256_MISMATCH" in cmd(B287,"compare",paths[0],tampered,success=False).stderr
    # State changes after capture must not be hidden.
    (y/"transaction.attempt").write_text("ATTEMPT|"+"f"*64+"\n")
    assert "READBACK_DIVERGENCE_HOLD" in cmd(B287,"verify",paths[1],"beta",y,B285,B283,success=False).stderr
    assert not any((d/"transaction.ack").exists() for d in (x,y,z))
    output={"schema":"sapphon-287-manifest-readback-v1","cases":cases,"tamper_rejected":True,
      "divergent_originals_retained":True,"independent_custody_verified":False,
      "independently_authenticated_witnesses":0,"independent_admission":"DENY",
      "winner":"NONE","recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>6:
        out=pathlib.Path(sys.argv[6]);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_287_IMMUTABLE_SOURCE_OWNED_BUNDLE_READBACK_HOLD",len(cases))
