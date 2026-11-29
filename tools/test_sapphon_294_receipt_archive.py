#!/usr/bin/env python3
"""SAPPHON-294: native signed receipt archive, replay, restart, detached readback."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<12:raise SystemExit("usage test.py b294 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [output]")
B294,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:12]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,success=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(x) for x in args],env=e,capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon294-") as temp:
 root=pathlib.Path(temp);source=root/"source";source.mkdir()
 (source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,success=False,abort="after_writer_before_ack")
 baseline=snapshot(source)
 bundle=root/"bundle";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 wkey=root/"witness.key";wpub=root/"witness.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",wkey)
 run("openssl","pkey","-in",wkey,"-pubout","-out",wpub)
 registry=root/"witness-registry";registry.mkdir()
 run(B289,"enroll",registry,"observerA",wpub)
 witness_anchor=root/"witness.anchor"
 witness_anchor.write_text(run(B290,"capture",registry,"observerA",wpub,B289,"stdout").stdout)
 signer=root/"custodian.key";public=root/"custodian.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",signer)
 run("openssl","pkey","-in",signer,"-pubout","-out",public)
 archive=root/"archive";archive.mkdir()
 def signed(label,custodian,nonce,whichkey=signer,whichpub=public,whichanchor=None):
  actual_anchor=whichanchor or witness_anchor
  e=root/(label+".enroll");e.write_text(run(B292,"enroll",custodian,whichpub,"stdout").stdout)
  receipt=root/(label+".receipt");sig=root/(label+".sig")
  receipt.write_text(run(B291,"receipt",actual_anchor,custodian,nonce,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",whichkey,"-in",receipt,"-out",sig)
  return (e,custodian,whichpub,receipt,sig,actual_anchor,nonce)
 def append(claim,success=True):
  return run(B294,"append",archive,B292,B291,*claim,success=success)
 def saved(label):
  p=root/(label+".detached")
  p.write_text(run(B294,"capture",archive,"stdout").stdout)
  return p
 n1="a"*64;n2="b"*64;n3="c"*64
 first=signed("first","custodianA",n1)
 assert "SOURCE_OWNED_ACCEPTED_HOLD" in append(first).stdout
 prefix=(archive/"receipts.log").read_bytes()
 anchor1=saved("first")
 assert "EXACT_SOURCE_OWNED_HOLD" in run(B294,"readback",archive,anchor1).stdout
 assert "DUPLICATE_EXACT_RECEIPT_HOLD" in append(first,False).stderr
 second=signed("second","custodianB",n1)
 assert "CROSS_CUSTODIAN_NONCE_REUSE_RETAINED_HOLD" in append(second).stdout
 # A later valid witness highwater changes the anchor while the custody nonce is reused.
 witness_ch=root/"witness-next.challenge";witness_sig=root/"witness-next.sig"
 witness_ch.write_text(run(B288,"challenge",bundle,"observerA","0"*63+"1").stdout)
 run("openssl","pkeyutl","-sign","-rawin","-inkey",wkey,"-in",witness_ch,"-out",witness_sig)
 run(B289,"accept",registry,"observerA","0"*63+"1",bundle,witness_ch,witness_sig,wpub,B288)
 changed_anchor=root/"witness-next.anchor"
 changed_anchor.write_text(run(B290,"capture",registry,"observerA",wpub,B289,"stdout").stdout)
 third=signed("third","custodianA",n1,whichanchor=changed_anchor)
 assert "SAME_CUSTODIAN_NONCE_EQUIVOCATION_RETAINED_HOLD" in append(third).stdout
 fourth=signed("fourth","custodianA",n2)
 assert "SIGNED_ANCHOR_FORK_RETAINED_HOLD" in append(fourth).stdout
 otherkey=root/"other.key";otherpub=root/"other.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",otherkey)
 run("openssl","pkey","-in",otherkey,"-pubout","-out",otherpub)
 fork=signed("enrollment-fork","custodianA",n3,otherkey,otherpub)
 assert "ENROLLMENT_FORK_RETAINED_HOLD" in append(fork).stdout
 # All new processes see the same hash-linked archive.
 latest=saved("latest")
 assert "EXACT_SOURCE_OWNED_HOLD" in run(B294,"readback",archive,latest).stdout
 aud=run(B294,"audit",archive).stdout
 assert "rows=5" in aud and "cross_custodian_nonce_reuse=1" in aud
 recorded_head=aud.split("head=")[1].split("|")[0]
 assert "VALID_SOURCE_OWNED" in run(B294,"audit",archive,recorded_head).stdout
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B294,"audit",archive,"0"*64,success=False).stderr
 # Tamper a separately retained anchor; it must not match.
 tampered=root/"tampered.detached"
 tampered.write_text(latest.read_text().replace("rows=5","rows=4"))
 assert "DETACHED_READBACK_DIVERGENCE_OR_ROLLBACK_HOLD" in run(B294,"readback",archive,tampered,success=False).stderr
 # Restore an earlier fully valid local prefix. A separately saved current anchor catches rollback.
 (archive/"receipts.log").write_bytes(prefix)
 assert "DETACHED_READBACK_DIVERGENCE_OR_ROLLBACK_HOLD" in run(B294,"readback",archive,latest,success=False).stderr
 assert "EXACT_SOURCE_OWNED_HOLD" in run(B294,"readback",archive,anchor1).stdout
 assert snapshot(source)==baseline and not (source/"transaction.ack").exists()
 result={"schema":"sapphon-294-source-owned-archive-v1","rows_before_rollback":5,
 "duplicate_receipt_rejected":True,"cross_custodian_reuse_retained":True,
 "same_custodian_equivocation_retained":True,"enrollment_fork_retained":True,
 "separate_process_restart_readback":True,"detached_anchor_detects_rollback":True,
 "source_transaction_unchanged":True,"external_custody_authenticated":False,
 "independent_witnesses":0,"admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>12:
  p=pathlib.Path(sys.argv[12]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_294_SOURCE_OWNED_APPEND_ONLY_EQUIVOCATION_HOLD")
