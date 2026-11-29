#!/usr/bin/env python3
"""SAPPHON-292 source-owned custodian enrollment, challenge continuity and equivocation."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<11:raise SystemExit("usage test.py b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [report]")
B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:11]]
A="a"*64;B="b"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,success=True,abort=None):
 env=os.environ.copy();env.pop("SAPPHON284_ABORT",None)
 if abort:env["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(x) for x in args],env=env,capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def state_hashes(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon292-") as temp:
 root=pathlib.Path(temp)
 source=root/"source";source.mkdir();(source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,success=False,abort="after_writer_before_ack")
 before=state_hashes(source)
 bundle=root/"bundle";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 wkey=root/"witness-private.pem";wpub=root/"witness-public.pem"
 run("openssl","genpkey","-algorithm","ED25519","-out",wkey)
 run("openssl","pkey","-in",wkey,"-pubout","-out",wpub)
 registry=root/"registry";registry.mkdir()
 run(B289,"enroll",registry,"observerA",wpub)
 anchor=root/"anchor";anchor.write_text(run(B290,"capture",registry,"observerA",wpub,B289,"stdout").stdout)
 key=root/"custodian-private.pem";pub=root/"custodian-public.pem"
 run("openssl","genpkey","-algorithm","ED25519","-out",key)
 run("openssl","pkey","-in",key,"-pubout","-out",pub)
 enrolled=root/"enrollment";enrolled.write_text(run(B292,"enroll","custodianA",pub,"stdout").stdout)
 assert "ENROLLMENT_SHA256|" in enrolled.read_text()
 def signed(label,challenge,whichkey=key,whichpub=pub):
  receipt=root/(label+".receipt");sig=root/(label+".signature")
  receipt.write_text(run(B291,"receipt",anchor,"custodianA",challenge,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",whichkey,"-in",receipt,"-out",sig)
  result=run(B292,"verify",enrolled,"custodianA",whichpub,receipt,sig,anchor,challenge,B291).stdout
  assert "verification=PINNED_KEY_SIGNATURE_VALID" in result and "independent_authentication=UNVERIFIED" in result
  return receipt,sig
 n1="0"*63+"1";n2="0"*63+"2"
 r1,s1=signed("one",n1);r2,s2=signed("two",n2)
 cont=run(B292,"continuity",enrolled,"custodianA",pub,r1,s1,anchor,n1,r2,s2,anchor,n2,B291).stdout
 assert "continuity=SAME_ANCHOR_SOURCE_OWNED_HOLD" in cont and "recovery_authorized=false" in cont
 assert "REPLAYED_CROSS_SESSION_CHALLENGE_HOLD" in run(B292,"continuity",enrolled,"custodianA",pub,r1,s1,anchor,n1,r1,s1,anchor,n1,B291,success=False).stderr
 otherkey=root/"other-private.pem";otherpub=root/"other-public.pem"
 run("openssl","genpkey","-algorithm","ED25519","-out",otherkey)
 run("openssl","pkey","-in",otherkey,"-pubout","-out",otherpub)
 other_enrolled=root/"other-enrollment"
 other_enrolled.write_text(run(B292,"enroll","custodianA",otherpub,"stdout").stdout)
 assert "SAME_IDENTITY_DIFFERENT_KEYS_HOLD" in run(B292,"compare-enroll",enrolled,other_enrolled).stdout
 assert "PINNED_KEY_SUBSTITUTION_HOLD" in run(B292,"verify",enrolled,"custodianA",otherpub,r1,s1,anchor,n1,B291,success=False).stderr
 assert "CUSTODIAN_IDENTITY_MISMATCH_HOLD" in run(B292,"verify",enrolled,"custodianB",pub,r1,s1,anchor,n1,B291,success=False).stderr
 assert "SIGNED_RECEIPT_REJECTED_HOLD" in run(B292,"verify",enrolled,"custodianA",pub,r1,s1,anchor,n2,B291,success=False).stderr
 bad=root/"tampered-enrollment";bad.write_text(enrolled.read_text().replace("custodianA","custodianB",1))
 assert "ENROLLMENT_DIGEST_MISMATCH_HOLD" in run(B292,"compare-enroll",bad,enrolled,success=False).stderr
 assert state_hashes(source)==before,"ORIGINAL_TRANSACTION_CHANGED"
 assert not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-292-enrollment-continuity-v1","source_owned_key_pinned":True,
 "different_challenges_verified":True,"same_challenge_replay_rejected":True,
 "key_substitution_rejected":True,"identity_substitution_rejected":True,
 "contradictory_enrollment_retained":True,"tampered_enrollment_rejected":True,
 "source_state_unchanged":True,"global_replay_register_present":False,
 "independent_custody_authenticated":False,"authenticated_independent_witnesses":0,
 "independent_admission":"DENY","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>11:
  p=pathlib.Path(sys.argv[11]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_292_SOURCE_OWNED_ENROLLMENT_CONTINUITY_HOLD")
