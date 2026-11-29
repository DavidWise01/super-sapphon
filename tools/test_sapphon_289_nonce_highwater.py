#!/usr/bin/env python3
"""SAPPHON-289 signed nonce admission, restart, key pinning and rollback audit."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<8:raise SystemExit("usage b289 b288 b287 b285 b284 b283 b282 [evidence]")
B289,B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:8]]
A="a"*64;B="b"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(*args,success=True,abort=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if abort:e["SAPPHON284_ABORT"]=abort
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=30,env=e)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def files(d):return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir() if p.is_file()}
def sign(root,label,nonce,bundle,key):
 challenge=root/(label+".challenge");signature=root/(label+".sig")
 challenge.write_text(run(B288,"challenge",bundle,"observerA",nonce).stdout)
 run("openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",challenge,"-out",signature)
 return challenge,signature
with tempfile.TemporaryDirectory(prefix="sapphon289-") as tmp:
 root=pathlib.Path(tmp);source=root/"source";source.mkdir()
 (source/"rotation.lock").write_bytes(b"")
 run(B282,"pin",source);run(B283,"enroll",source,A,R0)
 run(B284,"prepare",source,B283,A,B,R1,R0)
 run(B284,"apply",source,B283,success=False,abort="after_writer_before_ack")
 before=files(source)
 bundle=root/"bundle.txt";bundle.write_text(run(B287,"capture","sourceA",source,B285,B283,"stdout").stdout)
 reg=root/"registry";reg.mkdir()
 private=root/"signer.pem";pub=root/"signer.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",private)
 run("openssl","pkey","-in",private,"-pubout","-out",pub)
 pin=run(B289,"enroll",reg,"observerA",pub).stdout
 assert "enrollment=SOURCE_OWNED_PIN" in pin
 assert "ENROLLMENT_ALREADY_PINNED" in run(B289,"enroll",reg,"observerA",pub,success=False).stderr
 high1="0"*63+"1";high2="0"*63+"2"
 ch1,sig1=sign(root,"first",high1,bundle,private)
 initial= (reg/"nonce-ledger.log").read_bytes()
 first=run(B289,"accept",reg,"observerA",high1,bundle,ch1,sig1,pub,B288).stdout
 assert "accept=SOURCE_OWNED" in first
 head1=first.split("head=")[1].split("|")[0]
 assert "highwater="+high1 in run(B289,"audit",reg,"observerA",pub,head1).stdout
 # Every call starts a new OS process. The ledger must reject the same nonce after restart.
 assert "REPLAY_OR_BACKWARD_NONCE_HOLD" in run(B289,"accept",reg,"observerA",high1,bundle,ch1,sig1,pub,B288,success=False).stderr
 # A later valid nonce may be admitted once.
 ch2,sig2=sign(root,"second",high2,bundle,private)
 second=run(B289,"accept",reg,"observerA",high2,bundle,ch2,sig2,pub,B288).stdout
 head2=second.split("head=")[1].split("|")[0]
 assert head1!=head2
 assert "highwater="+high2 in run(B289,"audit",reg,"observerA",pub,head2).stdout
 assert "ROLLBACK_OR_HIGHWATER_MISMATCH_HOLD" in run(B289,"audit",reg,"observerA",pub,head1,success=False).stderr
 # Key substitution: second valid Ed25519 key must not satisfy original enrollment.
 other=root/"other.pem";otherpub=root/"other.pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",other)
 run("openssl","pkey","-in",other,"-pubout","-out",otherpub)
 assert "KEY_SUBSTITUTION_HOLD" in run(B289,"audit",reg,"observerA",otherpub,success=False).stderr
 high3="0"*63+"3"
 ch3,sig3=sign(root,"third",high3,bundle,private)
 assert "KEY_SUBSTITUTION_HOLD" in run(B289,"accept",reg,"observerA",high3,bundle,ch3,sig3,otherpub,B288,success=False).stderr
 forged=root/"forged.sig";forged.write_bytes(b"0"*64)
 assert "DETACHED_CHALLENGE_INVALID_HOLD" in run(B289,"accept",reg,"observerA",high3,bundle,ch3,forged,pub,B288,success=False).stderr
 # Restore a prior valid prefix and demonstrate anchor-dependent rollback detection.
 (reg/"nonce-ledger.log").write_bytes(initial)
 assert "ROLLBACK_OR_HIGHWATER_MISMATCH_HOLD" in run(B289,"audit",reg,"observerA",pub,head2,success=False).stderr
 assert files(source)==before,"ORIGINAL_TRANSACTION_STATE_CHANGED"
 assert not (source/"transaction.ack").exists()
 result={"schema":"sapphon-289-source-owned-nonce-v1","native_process_restart":True,
 "nonce_reuse_rejected":True,"backward_nonce_rejected":True,
 "key_substitution_rejected":True,"signature_forgery_rejected":True,
 "retained_head_detected_rollback":True,"without_retained_head_rollback_detected":False,
 "source_state_unchanged":True,"independent_witnesses":0,
 "independent_admission":"DENY","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>8:
  p=pathlib.Path(sys.argv[8]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_289_PINNED_KEY_NONCE_HIGHWATER_SOURCE_OWNED_HOLD")
