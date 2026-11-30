#!/usr/bin/env python3
"""SAPPHON-304: real native Ed25519 issuance/consume, restart, replay and coordinated source-owned rewrite."""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<7:raise SystemExit("usage b304 b303 b302 b300 b299 b298 [evidence]")
B304,B303,B302,B300,B299,B298=[pathlib.Path(x).resolve() for x in sys.argv[1:7]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def history(label):
 body=f"SAPPHON298|1|1|{label}|{'a'*64}|{'b'*64}|{'c'*64}|{'d'*64}|{'e'*64}|{'0'*64}"
 return (body+"|"+sha(body.encode())+"\n").encode()
with tempfile.TemporaryDirectory(prefix="sapphon304-") as t:
 root=pathlib.Path(t)
 archives=[]
 for c in "ABC":
  a=root/("archive"+c);a.mkdir();anc=root/(c+".anchor");archives.extend([a,anc])
 def local_archives(label):
  for i in (0,2,4):
   reg,anch=archives[i:i+2]
   (reg/"signed-challenges.log").write_bytes(history(label))
   anch.write_text(run(B298,"capture",reg,"stdout").stdout)
 def pin_file(name,nonce):
  p=root/name
  p.write_text(run(B302,"capture",B300,B299,B298,*archives,nonce,"stdout").stdout)
  return p
 key=root/"key";pub=root/"pub"
 run("openssl","genpkey","-algorithm","ED25519","-out",key)
 run("openssl","pkey","-in",key,"-pubout","-out",pub)
 enrollment=root/"enrollment"
 enrollment.write_text(run(B303,"enroll","same_controller",pub,"stdout").stdout)
 def response(name,pin,nonce):
  receipt=root/(name+".receipt");sig=root/(name+".sig")
  receipt.write_text(run(B303,"challenge",pin,enrollment,pub,nonce,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",receipt,"-out",sig)
  return receipt,sig
 def consume(reg,receipt,sig,pin,pin_nonce,nonce,ok=True):
  return run(B304,"consume",reg,B303,receipt,sig,pin,enrollment,pub,B302,B300,B299,B298,*archives,pin_nonce,nonce,ok=ok)
 local_archives("original")
 pin_nonce="1"*64
 nonce="2"*64
 pin=pin_file("stable.pin",pin_nonce)
 receipt,sig=response("first",pin,nonce)
 registry=root/"issued-registry";registry.mkdir()
 assert "CHALLENGE_ISSUED_SOURCE_OWNED" in run(B304,"issue",registry,pin,"same_controller",nonce).stdout
 initial=(registry/"challenges.log").read_bytes()
 initial_anchor=root/"initial.anchor"
 initial_anchor.write_text(run(B304,"capture",registry,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B304,"readback",registry,initial_anchor).stdout
 assert "ISSUE_NONCE_ALREADY_OBSERVED_HOLD" in run(B304,"issue",registry,pin,"same_controller",nonce,ok=False).stderr
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in consume(registry,receipt,sig,pin,pin_nonce,nonce).stdout
 assert "CHALLENGE_ALREADY_CONSUMED_HOLD" in consume(registry,receipt,sig,pin,pin_nonce,nonce,ok=False).stderr
 audit=run(B304,"audit",registry).stdout
 assert "rows=2" in audit and "issued=1" in audit and "consumed=1" in audit
 tip=audit.split("head=")[1].split("|")[0]
 assert "VALID_SOURCE_OWNED" in run(B304,"audit",registry,tip).stdout
 current_anchor=root/"current.anchor"
 current_anchor.write_text(run(B304,"capture",registry,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B304,"readback",registry,current_anchor).stdout
 unused="3"*64
 assert "CHALLENGE_NEVER_ISSUED_HOLD" in consume(registry,receipt,sig,pin,pin_nonce,unused,ok=False).stderr
 # Rewrite all archive and anchor bytes; stable pin fails old challenge validation.
 local_archives("replaced")
 assert "THREE_IDENTICAL_SOURCE_OWNED_HOLD" in run(B300,"reconcile",B299,B298,*archives).stdout
 assert "CHALLENGE_ALREADY_CONSUMED_HOLD" in consume(registry,receipt,sig,pin,pin_nonce,nonce,ok=False).stderr
 # Single controller can replace the pin and produce newly signed response AND issuance registry.
 new_pin=pin_file("controller.pin",pin_nonce)
 new_nonce="4"*64
 new_receipt,new_sig=response("controller-replacement",new_pin,new_nonce)
 forged_reg=root/"replacement-registry";forged_reg.mkdir()
 assert "CHALLENGE_ISSUED_SOURCE_OWNED" in run(B304,"issue",forged_reg,new_pin,"same_controller",new_nonce).stdout
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in consume(forged_reg,new_receipt,new_sig,new_pin,pin_nonce,new_nonce).stdout
 new_anchor=root/"new.anchor"
 new_anchor.write_text(run(B304,"capture",forged_reg,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B304,"readback",forged_reg,new_anchor).stdout
 # Local verifier is unable to distinguish the replacement if both the log and reference change.
 (registry/"challenges.log").write_bytes((forged_reg/"challenges.log").read_bytes())
 assert "VALID_SOURCE_OWNED" in run(B304,"audit",registry).stdout
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B304,"readback",registry,current_anchor,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(B304,"readback",registry,new_anchor).stdout
 # Restoring original ledger bytes does not match the later observed head.
 (registry/"challenges.log").write_bytes(initial)
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B304,"readback",registry,current_anchor,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(B304,"readback",registry,initial_anchor).stdout
 report={"schema":"sapphon-304-persistent-challenge-v1",
 "real_ed25519_response_qualified":True,"issue_then_consume":True,
 "duplicate_issuance_rejected":True,"repeated_consumption_after_restart_rejected":True,
 "unissued_nonce_rejected":True,"retained_highwater_rollback_rejected":True,
 "rewritten_all_archives_and_anchors_remain_locally_consistent":True,
 "shared_controller_rewrites_issuer_log_and_resigns":True,
 "old_retained_anchor_detects_issuer_rewrite":True,
 "replaced_anchor_fails_to_expose_shared_controller":True,
 "independent_challenge_issuer_authenticated":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>7:
  p=pathlib.Path(sys.argv[7]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_304_PERSISTENT_CHALLENGE_ISSUANCE_REPLAY_HOLD")
