#!/usr/bin/env python3
"""SAPPHON-293: real signatures, repeated challenges, enrollment forks and anchors."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<12:raise SystemExit("usage b293 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [output]")
B293,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:12]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,ok=True,abort=None):
 env=os.environ.copy();env.pop("SAPPHON284_ABORT",None)
 if abort:env["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True,env=env,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def digest_files(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon293-") as temp:
 root=pathlib.Path(temp);source=root/"source";source.mkdir()
 (source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,ok=False,abort="after_writer_before_ack")
 bundle=root/"bundle.txt";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 before=digest_files(source)
 wkey=root/"witness-private.pem";wpub=root/"witness-public.pem"
 run("openssl","genpkey","-algorithm","ED25519","-out",wkey)
 run("openssl","pkey","-in",wkey,"-pubout","-out",wpub)
 def anchored(label,nonce):
  d=root/label;d.mkdir();run(B289,"enroll",d,"observerA",wpub)
  c=root/(label+".challenge");s=root/(label+".sig")
  c.write_text(run(B288,"challenge",bundle,"observerA",nonce).stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",wkey,"-in",c,"-out",s)
  run(B289,"accept",d,"observerA",nonce,bundle,c,s,wpub,B288)
  anchor=root/(label+".anchor");anchor.write_text(run(B290,"capture",d,"observerA",wpub,B289,"stdout").stdout)
  return anchor
 a1=anchored("registryA","0"*63+"1")
 a2=anchored("registryB","0"*63+"2")
 key=root/"custodianA.pem";pub=root/"custodianA.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",key)
 run("openssl","pkey","-in",key,"-pubout","-out",pub)
 key2=root/"custodianB.pem";pub2=root/"custodianB.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",key2)
 run("openssl","pkey","-in",key2,"-pubout","-out",pub2)
 def claim(label,custodian,public,private,anchor,nonce):
  e=root/(label+".enrollment");e.write_text(run(B292,"enroll",custodian,public,"stdout").stdout)
  receipt=root/(label+".receipt");sig=root/(label+".sig")
  receipt.write_text(run(B291,"receipt",anchor,custodian,nonce,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",receipt,"-out",sig)
  assert "PINNED_KEY_SIGNATURE_VALID" in run(B292,"verify",e,custodian,public,receipt,sig,anchor,nonce,B291).stdout
  return [e,custodian,public,receipt,sig,anchor,nonce]
 nonce1="c"*64;nonce2="d"*64
 x=claim("first","custodianA",pub,key,a1,nonce1)
 same_nonce=claim("reused","custodianB",pub2,key2,a1,nonce1)
 different=claim("different","custodianB",pub2,key2,a1,nonce2)
 fork=claim("fork","custodianA",pub2,key2,a1,nonce2)
 divergent=claim("divergent","custodianB",pub2,key2,a2,nonce2)
 cases=[]
 def compare(name,left,right,expected,reason):
  preserved=[digest_files(source),{str(p):hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() for p in list(left[::1])[::1] if isinstance(p,pathlib.Path)}]
  out=run(B293,"compare",B292,B291,*left,*right).stdout
  assert "classification="+expected in out,(name,out)
  assert reason in out,(name,out)
  assert "recovery_authorized=false" in out and "independent_witnesses=0" in out
  assert preserved[0]==digest_files(source)
  cases.append({"case":name,"classification":expected,"reason":reason})
 compare("cross-custodian-challenge-reuse",x,same_nonce,"CONTRADICTORY_SOURCE_OWNED_HOLD","CROSS_CUSTODIAN_CHALLENGE_REUSE")
 compare("distinct-nonces-consistent-anchor",x,different,"SOURCE_OWNED_CONSISTENCY_ONLY_HOLD","DIFFERENT_CUSTODIAN_CLAIMS")
 compare("same-identity-different-key",x,fork,"CONTRADICTORY_SOURCE_OWNED_HOLD","SAME_CUSTODIAN_ENROLLMENT_FORK")
 compare("divergent-signed-anchors",x,divergent,"CONTRADICTORY_SOURCE_OWNED_HOLD","SIGNED_ANCHOR_DIVERGENCE")
 bad=root/"forged.sig";bad.write_bytes(b"0"*64)
 altered=list(x);altered[4]=bad
 assert "SOURCE_OWNED_RECEIPT_REJECTED_HOLD" in run(B293,"compare",B292,B291,*altered,*different,ok=False).stderr
 assert digest_files(source)==before and not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-293-cross-custodian-v1","cases":cases,
   "forged_signature_rejected":True,"source_state_unchanged":True,
   "global_replay_registry_authenticated":False,"independently_authenticated_witnesses":0,
   "independent_admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>12:
  p=pathlib.Path(sys.argv[12]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_293_CROSS_CUSTODIAN_SIGNED_EVIDENCE_HOLD",len(cases))
