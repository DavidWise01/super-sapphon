#!/usr/bin/env python3
"""SAPPHON-296 native checkpoint, suffix inclusion, replay and rollback regression."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<13:raise SystemExit("usage b296 b294 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [evidence]")
B296,B294,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:13]]
A="a"*64;B="b"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,ok=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30,env=e)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon296-") as t:
 root=pathlib.Path(t);source=root/"source";source.mkdir();(source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,ok=False,abort="after_writer_before_ack")
 original=snapshot(source)
 bundle=root/"bundle";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 witness_key=root/"witness.key";witness_pub=root/"witness.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",witness_key)
 run("openssl","pkey","-in",witness_key,"-pubout","-out",witness_pub)
 wr=root/"witness-registry";wr.mkdir()
 run(B289,"enroll",wr,"observerA",witness_pub)
 anchor=root/"witness.anchor";anchor.write_text(run(B290,"capture",wr,"observerA",witness_pub,B289,"stdout").stdout)
 signer=root/"custodian.key";pub=root/"custodian.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",signer)
 run("openssl","pkey","-in",signer,"-pubout","-out",pub)
 def signed(label,nonce):
  enroll=root/(label+".enroll");enroll.write_text(run(B292,"enroll","custodianA",pub,"stdout").stdout)
  receipt=root/(label+".receipt");receipt.write_text(run(B291,"receipt",anchor,"custodianA",nonce,"stdout").stdout)
  sig=root/(label+".signature")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",signer,"-in",receipt,"-out",sig)
  return enroll,"custodianA",pub,receipt,sig,anchor,nonce
 def append(d,claim):run(B294,"append",d,B292,B291,*claim)
 def retained(d,label):
  p=root/(label+".detached");p.write_text(run(B294,"capture",d,"stdout").stdout)
  return p
 one=root/"archiveA";two=root/"archiveB";one.mkdir();two.mkdir()
 first=signed("first","a"*64)
 append(one,first)
 shutil.copyfile(one/"receipts.log",two/"receipts.log")
 prior=(one/"receipts.log").read_bytes()
 detached1=retained(one,"initial")
 cp_nonce="1"*64;fresh="2"*64
 checkpoint=root/"checkpoint"
 checkpoint.write_text(run(B296,"checkpoint",B294,one,detached1,cp_nonce,"stdout").stdout)
 assert "CHECKPOINT_SHA256|" in checkpoint.read_text()
 next_a=signed("nextA","b"*64)
 append(one,next_a)
 detached2=retained(one,"current")
 proof=root/"proof"
 proof.write_text(run(B296,"prove",checkpoint,B294,one,detached2,fresh,"stdout").stdout)
 assert "suffix_rows=1" in proof.read_text()
 verified=run(B296,"verify",proof,checkpoint,B294,one,detached2,fresh).stdout
 assert "EXACT_SOURCE_OWNED_INCLUSION" in verified and "included_suffix_rows=1" in verified
 assert "CHALLENGE_REUSE_OR_FORMAT_HOLD" in run(B296,"prove",checkpoint,B294,one,detached2,cp_nonce,"stdout",ok=False).stderr
 assert "PROOF_SUBSTITUTION_OR_REPLAY_HOLD" in run(B296,"verify",proof,checkpoint,B294,one,detached2,"3"*64,ok=False).stderr
 bad=root/"modified-proof";bad.write_text(proof.read_text().replace("suffix_rows=1","suffix_rows=0"))
 assert "PROOF_SUBSTITUTION_OR_REPLAY_HOLD" in run(B296,"verify",bad,checkpoint,B294,one,detached2,fresh,ok=False).stderr
 # Independent source-owned fork: same ancestor, contradictory retained suffix.
 next_b=signed("nextB","c"*64)
 append(two,next_b)
 detached_b=retained(two,"branch")
 proof_b=root/"proofB";proof_b.write_text(run(B296,"prove",checkpoint,B294,two,detached_b,fresh,"stdout").stdout)
 assert proof.read_text()!=proof_b.read_text()
 assert "PROOF_SUBSTITUTION_OR_REPLAY_HOLD" in run(B296,"verify",proof,checkpoint,B294,two,detached_b,fresh,ok=False).stderr
 assert "EXACT_SOURCE_OWNED_INCLUSION" in run(B296,"verify",proof_b,checkpoint,B294,two,detached_b,fresh).stdout
 # Rollback state while retaining newer detached head.
 (one/"receipts.log").write_bytes(prior)
 assert "NATIVE294_readback_REJECTED_HOLD" in run(B296,"prove",checkpoint,B294,one,detached2,fresh,"stdout",ok=False).stderr
 # Same archive rolled back to original checkpoint is valid locally but cannot satisfy old proof.
 assert "PROOF_SUBSTITUTION_OR_REPLAY_HOLD" in run(B296,"verify",proof,checkpoint,B294,one,detached1,fresh,ok=False).stderr
 # Substitute one root's checkpoint with a different hash-valid ancestry.
 other_cp=root/"other-checkpoint"
 other_cp.write_text(run(B296,"checkpoint",B294,two,detached_b,"4"*64,"stdout").stdout)
 append(one,next_a)
 assert "SUBSTITUTED_ANCESTRY_HOLD" in run(B296,"prove",other_cp,B294,one,detached2,"5"*64,"stdout",ok=False).stderr
 assert snapshot(source)==original and not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-296-checkpoint-inclusion-v1","checkpoint_source_owned":True,
 "signed_suffix_inclusion_verified":True,"challenge_replay_rejected":True,
 "altered_proof_rejected":True,"fork_proofs_distinct_and_retained":True,
 "stale_anchor_rejected":True,"rollback_detected_with_retained_anchor":True,
 "ancestry_substitution_rejected":True,"transaction_unchanged":True,
 "externally_authenticated_witnesses":0,"independent_admission":"DENY",
 "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>13:
  out=pathlib.Path(sys.argv[13]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_296_CHECKPOINT_SUFFIX_PROOF_SOURCE_OWNED_HOLD")
