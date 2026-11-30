#!/usr/bin/env python3
"""SAPPHON-298 source-owned signed-challenge archive qualification."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
if len(sys.argv)<15:raise SystemExit("usage test b298 b297 b296 b294 b292 b291 b290 b289 b288 b287 b285 b284 b283 b282 [evidence]")
B298,B297,B296,B294,B292,B291,B290,B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(p).resolve() for p in sys.argv[1:15]]
A="a"*64;B="b"*64;R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,ok=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,env=e,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def snapshot(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
with tempfile.TemporaryDirectory(prefix="sapphon298-") as t:
 root=pathlib.Path(t);source=root/"source";source.mkdir();(source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0);run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,ok=False,abort="after_writer_before_ack")
 original=snapshot(source)
 bundle=root/"bundle";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 wk=root/"witness.key";wp=root/"witness.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",wk)
 run("openssl","pkey","-in",wk,"-pubout","-out",wp)
 wr=root/"witness-registry";wr.mkdir();run(B289,"enroll",wr,"observerA",wp)
 wa=root/"witness.anchor";wa.write_text(run(B290,"capture",wr,"observerA",wp,B289,"stdout").stdout)
 def keypair(label):
  key=root/(label+".key");pub=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",key)
  run("openssl","pkey","-in",key,"-pubout","-out",pub)
  return key,pub
 sk,sp=keypair("custodyA")
 vk,vp=keypair("custodyB")
 def witness_claim(label,nonce):
  enrollment=root/(label+".enroll")
  enrollment.write_text(run(B292,"enroll","custodianA",sp,"stdout").stdout)
  receipt=root/(label+".receipt")
  receipt.write_text(run(B291,"receipt",wa,"custodianA",nonce,"stdout").stdout)
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",sk,"-in",receipt,"-out",sig)
  return enrollment,"custodianA",sp,receipt,sig,wa,nonce
 a=root/"archiveA";b=root/"archiveB";a.mkdir();b.mkdir()
 initial=witness_claim("first","a"*64)
 run(B294,"append",a,B292,B291,*initial)
 shutil.copyfile(a/"receipts.log",b/"receipts.log")
 anch0=root/"ancestor.anchor";anch0.write_text(run(B294,"capture",a,"stdout").stdout)
 checkpoint=root/"checkpoint"
 cp_nonce="1"*64;inc_nonce="2"*64
 checkpoint.write_text(run(B296,"checkpoint",B294,a,anch0,cp_nonce,"stdout").stdout)
 fork_a=witness_claim("forkA","b"*64);fork_b=witness_claim("forkB","c"*64)
 run(B294,"append",a,B292,B291,*fork_a)
 run(B294,"append",b,B292,B291,*fork_b)
 aa=root/"archiveA.anchor";ab=root/"archiveB.anchor"
 aa.write_text(run(B294,"capture",a,"stdout").stdout)
 ab.write_text(run(B294,"capture",b,"stdout").stdout)
 proof_a=root/"proofA";proof_b=root/"proofB"
 proof_a.write_text(run(B296,"prove",checkpoint,B294,a,aa,inc_nonce,"stdout").stdout)
 proof_b.write_text(run(B296,"prove",checkpoint,B294,b,ab,inc_nonce,"stdout").stdout)
 assert proof_a.read_bytes()!=proof_b.read_bytes()
 def signed(label,proof,custodian,private,public,nonce):
  enrolled=root/(label+".enrollment")
  enrolled.write_text(run(B292,"enroll",custodian,public,"stdout").stdout)
  rec=root/(label+".signed")
  rec.write_text(run(B297,"challenge",proof,enrolled,custodian,public,nonce,"stdout").stdout)
  sig=root/(label+".signature")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",rec,"-out",sig)
  return rec,sig,proof,checkpoint,B296,B294,a if proof==proof_a else b,aa if proof==proof_a else ab,inc_nonce,enrolled,custodian,public,nonce
 cnonce="3"*64
 first=signed("custodyA",proof_a,"custodianA",sk,sp,cnonce)
 contradictory=signed("custodyA-fork",proof_b,"custodianA",sk,sp,cnonce)
 cross=signed("custodyB",proof_b,"custodianB",vk,vp,cnonce)
 later=signed("custodyA-next",proof_b,"custodianA",sk,sp,"4"*64)
 archive=root/"signed-archive";archive.mkdir()
 def append(claim,ok=True):return run(B298,"append",archive,B297,*claim,ok=ok)
 assert "SOURCE_OWNED_RECORD_HOLD" in append(first).stdout
 old_prefix=(archive/"signed-challenges.log").read_bytes()
 first_anchor=root/"first.detached";first_anchor.write_text(run(B298,"capture",archive,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B298,"readback",archive,first_anchor).stdout
 assert "EXACT_DUPLICATE_SIGNED_CHALLENGE_HOLD" in append(first,False).stderr
 assert "SAME_CUSTODIAN_CHALLENGE_EQUIVOCATION_RETAINED_HOLD" in append(contradictory).stdout
 assert "CROSS_CUSTODIAN_CHALLENGE_REPLAY_RETAINED_HOLD" in append(cross).stdout
 assert "SIGNED_PROOF_FORK_RETAINED_HOLD" in append(later).stdout
 # Separate OS processes read the same archive.
 aud=run(B298,"audit",archive).stdout
 assert "rows=4" in aud and "repeated_nonce_observations=2" in aud
 head=aud.split("head=")[1].split("|")[0]
 assert "VALID_SOURCE_OWNED" in run(B298,"audit",archive,head).stdout
 latest=root/"latest.detached";latest.write_text(run(B298,"capture",archive,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B298,"readback",archive,latest).stdout
 forged=list(later)
 badsig=root/"forged.sig";badsig.write_bytes(b"0"*64)
 forged[1]=badsig
 assert "SIGNED_CHALLENGE_REJECTED_HOLD" in append(forged,False).stderr
 key_swapped=list(later);key_swapped[-2]=vp
 assert "SIGNED_CHALLENGE_REJECTED_HOLD" in append(key_swapped,False).stderr
 tampered=root/"altered.detached";tampered.write_text(latest.read_text().replace("rows=4","rows=5"))
 assert "DETACHED_ANCHOR_MISMATCH_OR_ROLLBACK_HOLD" in run(B298,"readback",archive,tampered,ok=False).stderr
 (archive/"signed-challenges.log").write_bytes(old_prefix)
 assert "HIGHWATER_MISMATCH_OR_ROLLBACK_HOLD" in run(B298,"audit",archive,head,ok=False).stderr
 assert "DETACHED_ANCHOR_MISMATCH_OR_ROLLBACK_HOLD" in run(B298,"readback",archive,latest,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(B298,"readback",archive,first_anchor).stdout
 assert snapshot(source)==original and not (source/"transaction.ack").exists()
 report={"schema":"sapphon-298-signed-challenge-archive-v1","rows_before_rollback":4,
 "repeat_duplicate_rejected":True,"same_custodian_nonce_equivocation_retained":True,
 "cross_custodian_nonce_replay_retained":True,"different_signed_proof_retained":True,
 "cross_process_readback":True,"invalid_signature_rejected":True,
 "public_key_substitution_rejected":True,"retained_anchor_detects_rollback":True,
 "source_transaction_unchanged":True,"authenticated_independent_custodians":0,
 "independent_admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>15:
  dest=pathlib.Path(sys.argv[15]);dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_298_SIGNED_CHALLENGE_ARCHIVE_HOLD")
