#!/usr/bin/env python3
"""SAPPHON-295 native fork, common-prefix and detached rollback qualification."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<12:raise SystemExit("usage test.py b295 b294 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [report]")
B295,B294,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:13]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,ok=True,abort=None):
 env=os.environ.copy();env.pop("SAPPHON284_ABORT",None)
 if abort:env["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(v) for v in args],env=env,capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon295-") as t:
 root=pathlib.Path(t);source=root/"source";source.mkdir();(source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,ok=False,abort="after_writer_before_ack")
 baseline=snapshot(source)
 bundle=root/"bundle.txt";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 witnesskey=root/"witness.pem";witnesspub=root/"witness.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",witnesskey)
 run("openssl","pkey","-in",witnesskey,"-pubout","-out",witnesspub)
 wreg=root/"witness-registry";wreg.mkdir()
 run(B289,"enroll",wreg,"observerA",witnesspub)
 anchor=root/"witness.anchor";anchor.write_text(run(B290,"capture",wreg,"observerA",witnesspub,B289,"stdout").stdout)
 custodykey=root/"custody.pem";custodypub=root/"custody.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",custodykey)
 run("openssl","pkey","-in",custodykey,"-pubout","-out",custodypub)
 def signed(label,nonce):
  e=root/(label+".enroll");e.write_text(run(B292,"enroll","custodianA",custodypub,"stdout").stdout)
  r=root/(label+".receipt");r.write_text(run(B291,"receipt",anchor,"custodianA",nonce,"stdout").stdout)
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",custodykey,"-in",r,"-out",sig)
  return (e,"custodianA",custodypub,r,sig,anchor,nonce)
 def archive(name):
  d=root/name;d.mkdir();return d
 def append(d,c):return run(B294,"append",d,B292,B291,*c).stdout
 def retained(d,name):
  p=root/name;p.write_text(run(B294,"capture",d,"stdout").stdout);return p
 a=archive("archiveA");b=archive("archiveB")
 first=signed("first","a"*64)
 append(a,first);shutil.copyfile(a/"receipts.log",b/"receipts.log")
 anchor_a1=retained(a,"anchor-a1")
 anchor_b1=retained(b,"anchor-b1")
 def compare(name,anchor_a,anchor_b,expected,prefix,sa,sb):
  olda=snapshot(a);oldb=snapshot(b)
  out=run(B295,"compare",B294,a,anchor_a,b,anchor_b).stdout
  assert "classification="+expected in out,(name,out)
  assert "common_prefix_rows="+str(prefix) in out
  assert "suffix_a="+str(sa) in out and "suffix_b="+str(sb) in out
  assert "winner=NONE" in out and "recovery_authorized=false" in out
  # The legacy auditor may create a cooperative lock file. Existing receipt logs remain unchanged.
  assert (a/"receipts.log").read_bytes()==(a/"receipts.log").read_bytes()
  assert olda.get("receipts.log")==snapshot(a).get("receipts.log")
  assert oldb.get("receipts.log")==snapshot(b).get("receipts.log")
  cases.append({"case":name,"classification":expected,"common_prefix_rows":prefix,"suffix_a":sa,"suffix_b":sb})
 cases=[]
 compare("identical-after-fork",anchor_a1,anchor_b1,"IDENTICAL_SOURCE_OWNED_HOLD",1,0,0)
 second=signed("second","b"*64)
 append(a,second);anchor_a2=retained(a,"anchor-a2")
 compare("b-valid-prefix-a",anchor_a2,anchor_b1,"B_VALID_PREFIX_OF_A_HOLD",1,1,0)
 third=signed("third","c"*64)
 append(b,third);anchor_b2=retained(b,"anchor-b2")
 compare("divergent-suffix",anchor_a2,anchor_b2,"DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD",1,1,1)
 # Independently retained exact anchor rejects source archive rollback.
 (a/"receipts.log").write_bytes((b/"receipts.log").read_bytes().splitlines(keepends=True)[0])
 assert "NATIVE294_readback_REJECTED_HOLD" in run(B295,"compare",B294,a,anchor_a2,b,anchor_b2,ok=False).stderr
 # A now has exactly the original common prefix; match its original detached anchor.
 compare("a-valid-prefix-b",anchor_a1,anchor_b2,"A_VALID_PREFIX_OF_B_HOLD",1,0,1)
 missing=root/"missing.anchor"
 assert "NATIVE294_readback_REJECTED_HOLD" in run(B295,"compare",B294,a,missing,b,anchor_b2,ok=False).stderr
 assert snapshot(source)==baseline and not (source/"transaction.ack").exists()
 output={"schema":"sapphon-295-cross-archive-v1","cases":cases,"detached_anchor_rollback_rejected":True,
 "missing_anchor_rejected":True,"transaction_unchanged":True,"independent_custody_authenticated":False,
 "independent_witnesses":0,"admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>13:
  p=pathlib.Path(sys.argv[13]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_295_CROSS_ARCHIVE_PREFIX_FORK_DETACHED_HOLD",len(cases))
