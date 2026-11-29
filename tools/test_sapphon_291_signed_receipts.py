#!/usr/bin/env python3
"""SAPPHON-291 signed custody receipt and same-height equivocation regression."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<10:raise SystemExit("usage test.py bin291 bin290 bin289 bin288 bin287 bin285 bin284 bin283 bin282 [evidence]")
B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:10]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def call(*args,success=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True,env=e,timeout=30)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snap(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon291-") as t:
 root=pathlib.Path(t);source=root/"source";source.mkdir()
 (source/"rotation.lock").write_bytes(b"")
 call(B282,"pin",source);call(B283,"enroll",source,A,R0)
 call(B284,"prepare",source,B283,A,B,R1,R0)
 call(B284,"apply",source,B283,success=False,abort="after_writer_before_ack")
 initial=snap(source)
 bundle=root/"bundle";bundle.write_text(call(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 key=root/"signer.pem";pub=root/"signer.pub"
 call("openssl","genpkey","-algorithm","ED25519","-out",key)
 call("openssl","pkey","-in",key,"-pubout","-out",pub)
 def registry(label,nonce):
  reg=root/label;reg.mkdir()
  call(B289,"enroll",reg,"observerA",pub)
  ch=root/(label+".challenge");sig=root/(label+".sig")
  ch.write_text(call(B288,"challenge",bundle,"observerA",nonce).stdout)
  call("openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",ch,"-out",sig)
  call(B289,"accept",reg,"observerA",nonce,bundle,ch,sig,pub,B288)
  anc=root/(label+".anchor")
  anc.write_text(call(B290,"capture",reg,"observerA",pub,B289,"stdout").stdout)
  return reg,anc
 reg1,anchor1=registry("reg1","0"*63+"1")
 reg2,anchor2=registry("reg2","0"*63+"2")
 reg3,anchor3=registry("reg3","0"*63+"1")
 ckey=root/"custody.pem";cpub=root/"custody.pub"
 call("openssl","genpkey","-algorithm","ED25519","-out",ckey)
 call("openssl","pkey","-in",ckey,"-pubout","-out",cpub)
 challenge="d"*64
 def signed(anchor,label,custodian="custodianA"):
  r=root/(label+".receipt");sig=root/(label+".signature")
  r.write_text(call(B291,"receipt",anchor,custodian,challenge,"stdout").stdout)
  call("openssl","pkeyutl","-sign","-rawin","-inkey",ckey,"-in",r,"-out",sig)
  assert "signature=VALID_ED25519" in call(B291,"verify",r,sig,cpub,anchor,custodian,challenge).stdout
  return r,sig
 r1,s1=signed(anchor1,"one")
 r2,s2=signed(anchor2,"two")
 r3,s3=signed(anchor3,"three")
 # Both signed by the same test key, but separate custodian labels are still source-owned.
 r2b,s2b=signed(anchor2,"two-b","custodianB")
 conflicting=call(B291,"compare",r1,s1,cpub,anchor1,"custodianA",r2b,s2b,cpub,anchor2,"custodianB",challenge).stdout
 assert "SIGNED_SAME_HEIGHT_CONTRADICTION_HOLD" in conflicting,conflicting
 repeated=call(B291,"compare",r1,s1,cpub,anchor1,"custodianA",r3,s3,cpub,anchor3,"custodianA",challenge).stdout
 assert "SIGNED_SOURCE_OWNED_AGREEMENT_HOLD" in repeated,repeated
 assert "SAME_CUSTODIAN_EQUIVOCATION_HOLD" in call(B291,"compare",r1,s1,cpub,anchor1,"custodianA",r2,s2,cpub,anchor2,"custodianA",challenge).stdout
 assert "RECEIPT_SUBSTITUTION_OR_REPLAY_HOLD" in call(B291,"verify",r1,s1,cpub,anchor1,"custodianA","e"*64,success=False).stderr
 assert "RECEIPT_SUBSTITUTION_OR_REPLAY_HOLD" in call(B291,"verify",r1,s1,cpub,anchor2,"custodianA",challenge,success=False).stderr
 badsig=root/"bad.sig";badsig.write_bytes(b"0"*64)
 assert "DETACHED_SIGNATURE_INVALID_HOLD" in call(B291,"verify",r1,badsig,cpub,anchor1,"custodianA",challenge,success=False).stderr
 altered=root/"altered.anchor";altered.write_text(anchor1.read_text().replace("rows=2","rows=3"))
 assert "ANCHOR_HASH_MISMATCH_HOLD" in call(B291,"receipt",altered,"custodianA",challenge,"stdout",success=False).stderr
 assert snap(source)==initial,"ORIGINAL_SOURCE_MUTATED"
 assert not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-291-signed-source-owned-custody-v1",
 "valid_signature":True,"same_height_contradiction_retained":True,
 "same_custodian_equivocation_retained":True,"challenge_substitution_rejected":True,
 "anchor_substitution_rejected":True,"invalid_signature_rejected":True,
 "original_state_unchanged":True,"independently_authenticated_witnesses":0,
 "external_custody_authenticated":False,"admission":"DENY","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>10:
  p=pathlib.Path(sys.argv[10]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_291_SIGNED_CUSTODY_RECEIPTS_EQUIVOCATION_HOLD")
