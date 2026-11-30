#!/usr/bin/env python3
"""SAPPHON-297 native signed custody challenges, fork retention and restart reverify."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<14:raise SystemExit("usage test b297 b296 b294 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [evidence]")
B297,B296,B294,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(p).resolve() for p in sys.argv[1:14]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,ok=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30,env=e)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snap(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon297-") as t:
 root=pathlib.Path(t);source=root/"source";source.mkdir();(source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0);run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,ok=False,abort="after_writer_before_ack")
 baseline=snap(source)
 bundle=root/"bundle";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 wk=root/"witness.key";wp=root/"witness.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",wk)
 run("openssl","pkey","-in",wk,"-pubout","-out",wp)
 wr=root/"witness-registry";wr.mkdir();run(B289,"enroll",wr,"observerA",wp)
 witness_anchor=root/"witness.anchor"
 witness_anchor.write_text(run(B290,"capture",wr,"observerA",wp,B289,"stdout").stdout)
 signer=root/"custody.key";pub=root/"custody.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",signer)
 run("openssl","pkey","-in",signer,"-pubout","-out",pub)
 enrollment=root/"custody.enroll";enrollment.write_text(run(B292,"enroll","custodianA",pub,"stdout").stdout)
 def claim(label,nonce):
  r=root/(label+".receipt");r.write_text(run(B291,"receipt",witness_anchor,"custodianA",nonce,"stdout").stdout)
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",signer,"-in",r,"-out",sig)
  return enrollment,"custodianA",pub,r,sig,witness_anchor,nonce
 def archive_anchor(d,name):
  p=root/name;p.write_text(run(B294,"capture",d,"stdout").stdout);return p
 a=root/"archiveA";b=root/"archiveB";a.mkdir();b.mkdir()
 first=claim("first","a"*64)
 run(B294,"append",a,B292,B291,*first)
 shutil.copyfile(a/"receipts.log",b/"receipts.log")
 ancestor_anchor=archive_anchor(a,"ancestor.anchor")
 checkpoint=root/"checkpoint"
 cpnonce="1"*64;incnonce="2"*64;custnonce="3"*64
 checkpoint.write_text(run(B296,"checkpoint",B294,a,ancestor_anchor,cpnonce,"stdout").stdout)
 claim_a=claim("branchA","b"*64);claim_b=claim("branchB","c"*64)
 run(B294,"append",a,B292,B291,*claim_a);run(B294,"append",b,B292,B291,*claim_b)
 aa=archive_anchor(a,"branchA.anchor");ab=archive_anchor(b,"branchB.anchor")
 proof_a=root/"proofA";proof_b=root/"proofB"
 proof_a.write_text(run(B296,"prove",checkpoint,B294,a,aa,incnonce,"stdout").stdout)
 proof_b.write_text(run(B296,"prove",checkpoint,B294,b,ab,incnonce,"stdout").stdout)
 assert proof_a.read_bytes()!=proof_b.read_bytes()
 def custody(label,proof,challenge):
  receipt=root/(label+".custody-receipt")
  receipt.write_text(run(B297,"challenge",proof,enrollment,"custodianA",pub,challenge,"stdout").stdout)
  signature=root/(label+".custody-sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",signer,"-in",receipt,"-out",signature)
  return receipt,signature
 ra,sa=custody("custodyA",proof_a,custnonce)
 rb,sb=custody("custodyB",proof_b,custnonce)
 def verify(receipt,sig,proof,arch,nonce=custnonce,ok=True,actual_enroll=enrollment,actual_key=pub):
  return run(B297,"verify",receipt,sig,proof,checkpoint,B296,B294,arch[0],arch[1],incnonce,actual_enroll,"custodianA",actual_key,nonce,ok=ok)
 assert "signature=VALID_ED25519" in verify(ra,sa,proof_a,(a,aa)).stdout
 assert "signature=VALID_ED25519" in verify(rb,sb,proof_b,(b,ab)).stdout
 # A fresh OS process must verify without trusting any previous stdout or ephemeral memory.
 assert "signature=VALID_ED25519" in verify(ra,sa,proof_a,(a,aa)).stdout
 compared=run(B297,"compare",ra,sa,pub,rb,sb,pub).stdout
 assert "REPLAYED_CHALLENGE_SIGNED_FORK_HOLD" in compared
 assert "both_retained=true" in compared and "recovery_authorized=false" in compared
 # Exact nonce mismatch and proof substitution must fail before any promotion.
 assert "CHALLENGE_BINDING_OR_REPLAY_HOLD" in verify(ra,sa,proof_a,(a,aa),"4"*64,ok=False).stderr
 assert "CHALLENGE_BINDING_OR_REPLAY_HOLD" in verify(ra,sa,proof_b,(b,ab),ok=False).stderr
 badsig=root/"invalid.sig";badsig.write_bytes(b"0"*64)
 assert "SIGNATURE_INVALID_HOLD" in verify(ra,badsig,proof_a,(a,aa),ok=False).stderr
 otherkey=root/"other.key";otherpub=root/"other.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",otherkey)
 run("openssl","pkey","-in",otherkey,"-pubout","-out",otherpub)
 assert "ENROLLMENT_PIN_OR_IDENTITY_HOLD" in verify(ra,sa,proof_a,(a,aa),ok=False,actual_key=otherpub).stderr
 # Roll back to checkpoint while retaining the newer detached anchor.
 (a/"receipts.log").write_bytes((b/"receipts.log").read_bytes().splitlines(keepends=True)[0])
 assert "UPSTREAM_INCLUSION_REJECTED_HOLD" in verify(ra,sa,proof_a,(a,aa),ok=False).stderr
 assert snap(source)==baseline and not (source/"transaction.ack").exists()
 evidence={"schema":"sapphon-297-signed-checkpoint-challenge-v1",
 "two_signed_fork_proofs":True,"repeated_challenge_signed_fork_retained":True,
 "fresh_process_reverify":True,"wrong_challenge_rejected":True,
 "proof_substitution_rejected":True,"invalid_signature_rejected":True,
 "key_substitution_rejected":True,"stale_anchor_after_rollback_rejected":True,
 "source_transaction_unchanged":True,"independent_key_enrollment":False,
 "independent_witnesses":0,"independent_admission":"DENY",
 "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>14:
  p=pathlib.Path(sys.argv[14]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_297_SIGNED_FORK_CHALLENGE_SOURCE_OWNED_HOLD")
