#!/usr/bin/env python3
"""SAPPHON-290 detached highwater anchor tests against native 289 custody registry."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<9:raise SystemExit("usage test.py b290 b289 b288 b287 b285 b284 b283 b282 [evidence]")
B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:9]]
A="a"*64;B="b"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,success=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True,env=e,timeout=30)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon290-") as temp:
 root=pathlib.Path(temp);source=root/"source";source.mkdir()
 (source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,success=False,abort="after_writer_before_ack")
 before=snapshot(source)
 bundle=root/"bundle.txt";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 registry=root/"registry";registry.mkdir()
 private=root/"signer.pem";public=root/"signer.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",private)
 run("openssl","pkey","-in",private,"-pubout","-out",public)
 run(B289,"enroll",registry,"observerA",public)
 def capture(name):
  p=root/name;p.write_text(run(B290,"capture",registry,"observerA",public,B289,"stdout").stdout)
  return p
 def accept(nonce,label):
  ch=root/(label+".challenge");sg=root/(label+".signature")
  ch.write_text(run(B288,"challenge",bundle,"observerA",nonce).stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",ch,"-out",sg)
  run(B289,"accept",registry,"observerA",nonce,bundle,ch,sg,public,B288)
 anchor0=capture("anchor0.txt")
 nonce1="0"*63+"1";nonce2="0"*63+"2"
 accept(nonce1,"one")
 anchor1=capture("anchor1.txt")
 retained_prefix=(registry/"nonce-ledger.log").read_bytes()
 assert "DESCENDANT_SOURCE_OWNED_HOLD" in run(B290,"inspect",anchor0,registry,"observerA",public,B289).stdout
 assert "EXACT_SOURCE_OWNED_HOLD" in run(B290,"inspect",anchor1,registry,"observerA",public,B289).stdout
 accept(nonce2,"two")
 anchor2=capture("anchor2.txt")
 assert "DESCENDANT_SOURCE_OWNED_HOLD" in run(B290,"inspect",anchor1,registry,"observerA",public,B289).stdout
 assert "DIFFERENT_HEIGHT_UNRESOLVED_HOLD" in run(B290,"compare",anchor1,anchor2).stdout
 assert "SOURCE_OWNED_AGREEMENT_HOLD" in run(B290,"compare",anchor1,anchor1).stdout
 # Replace later local ledger with earlier legitimate prefix; separately retained head detects rollback.
 (registry/"nonce-ledger.log").write_bytes(retained_prefix)
 assert "REGISTRY_ROLLBACK_HOLD" in run(B290,"inspect",anchor2,registry,"observerA",public,B289).stdout
 assert "EXACT_SOURCE_OWNED_HOLD" in run(B290,"inspect",anchor1,registry,"observerA",public,B289).stdout
 # Self-hash tampering is not silently treated as valid.
 altered=root/"altered.txt";altered.write_text(anchor2.read_text().replace("rows=3","rows=4"))
 assert "ANCHOR_DIGEST_MISMATCH_HOLD" in run(B290,"compare",anchor1,altered,success=False).stderr
 missing=root/"missing.txt"
 assert "FILE_MISSING_HOLD" in run(B290,"compare",anchor1,missing,success=False).stderr
 # Same-height contradictory anchor is constructed by another genuinely source-owned registry,
 # not by modifying the trusted detached anchor.
 other=root/"other-registry";other.mkdir()
 run(B289,"enroll",other,"observerA",public)
 ch=root/"different.challenge";sig=root/"different.signature"
 ch.write_text(run(B288,"challenge",bundle,"observerA","0"*63+"f").stdout)
 run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",ch,"-out",sig)
 run(B289,"accept",other,"observerA","0"*63+"f",bundle,ch,sig,public,B288)
 different=root/"different.txt"
 different.write_text(run(B290,"capture",other,"observerA",public,B289,"stdout").stdout)
 assert "CONTRADICTORY_SAME_HEIGHT_HOLD" in run(B290,"compare",anchor1,different).stdout
 assert snapshot(source)==before,"SAPPHON_290_SOURCE_MUTATED"
 assert not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-290-detached-highwater-v1","exact_readback":True,
 "descendant_source_owned":True,"rollback_detected_with_retained_anchor":True,
 "tampered_anchor_rejected":True,"missing_anchor_rejected":True,
 "contradictory_same_height_retained":True,"source_state_unchanged":True,
 "independent_retention_authenticated":False,"independent_witnesses":0,
 "admission":"DENY","recovery_authorized":False,"winner":"NONE","decision":"HOLD"}
 if len(sys.argv)>9:
  p=pathlib.Path(sys.argv[9]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_290_DETACHED_HIGHWATER_SOURCE_OWNED_HOLD")
