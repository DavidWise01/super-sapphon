#!/usr/bin/env python3
"""SAPPHON-315: dual-signed key rotations, retired-key quarantine, retained highwater.
All keys/identities are synthetic and source-owned, not independently authenticated.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<2:raise SystemExit("usage test.py <rust315> [evidence]")
BIN=pathlib.Path(sys.argv[1]).resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],text=True,capture_output=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon315-") as t:
 root=pathlib.Path(t);reg=root/"custodian";reg.mkdir()
 def key(label):
  sk=root/(label+".priv");pub=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pub)
  return sk,pub
 def cap(r,label):
  f=root/(label+".anchor");f.write_text(run(BIN,"capture",r,"stdout").stdout);return f
 def head(r):
  return run(BIN,"audit",r).stdout.split("head=")[1].split("|")[0]
 def prepare(r,old,new,nonce,label):
  f=root/(label+".transition");f.write_text(run(BIN,"prepare",r,old,new,nonce,"stdout").stdout);return f
 def sign(priv,message,label):
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",priv,"-in",message,"-out",sig)
  return sig
 def rotate(r,old,new,transition,sig_old,sig_new,nonce,h,ok=True):
  return run(BIN,"rotate",r,old,new,transition,sig_old,sig_new,nonce,h,ok=ok)
 sk0,pk0=key("first")
 sk1,pk1=key("successor")
 sk2,pk2=key("third")
 attacker_sk,attacker_pk=key("attacker")
 assert "SOURCE_OWNED_ENROLLMENT_HOLD" in run(BIN,"enroll",reg,"controller_alpha",pk0).stdout
 assert "ENROLLMENT_ALREADY_PRESENT_HOLD" in run(BIN,"enroll",reg,"controller_alpha",pk0,ok=False).stderr
 original_anchor=cap(reg,"original")
 assert "CURRENT_SOURCE_OWNED_ONLY" in run(BIN,"authorize",reg,pk0,original_anchor).stdout
 nonce1="1"*64;start=head(reg)
 trans1=prepare(reg,pk0,pk1,nonce1,"t1")
 oldsig1=sign(sk0,trans1,"t1-old");newsig1=sign(sk1,trans1,"t1-new")
 assert "SIGNATURE_INVALID_HOLD" in rotate(reg,pk0,pk1,trans1,sign(attacker_sk,trans1,"t1-wrong"),newsig1,nonce1,start,ok=False).stderr
 assert "SIGNATURE_INVALID_HOLD" in rotate(reg,pk0,pk1,trans1,oldsig1,sign(attacker_sk,trans1,"t1-wrong-new"),nonce1,start,ok=False).stderr
 assert "EXPECTED_HIGHWATER_STALE_HOLD" in rotate(reg,pk0,pk1,trans1,oldsig1,newsig1,nonce1,"0"*64,ok=False).stderr
 changed=root/"changed-transition";changed.write_text(trans1.read_text().replace("controller_alpha","controller_other"))
 assert "TRANSITION_BYTES_CHANGED_HOLD" in rotate(reg,pk0,pk1,changed,oldsig1,newsig1,nonce1,start,ok=False).stderr
 result1=rotate(reg,pk0,pk1,trans1,oldsig1,newsig1,nonce1,start).stdout
 assert "DUAL_SIGNED_ROTATION_HOLD" in result1
 assert "retired_key=" in result1 and "independent_witnesses=0" in result1
 after_one=cap(reg,"after-one")
 assert "RETIRED_KEY_QUARANTINED_HOLD" in run(BIN,"authorize",reg,pk0,after_one,ok=False).stderr
 assert "CURRENT_SOURCE_OWNED_ONLY" in run(BIN,"authorize",reg,pk1,after_one).stdout
 assert "PINNED_HIGHWATER_CHANGED_HOLD" in run(BIN,"authorize",reg,pk0,original_anchor,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(BIN,"readback",reg,after_one).stdout
 assert "DETACHED_HIGHWATER_CHANGED_HOLD" in run(BIN,"readback",reg,original_anchor,ok=False).stderr
 assert "STALE_OR_WRONG_CURRENT_KEY_HOLD" in run(BIN,"prepare",reg,pk0,pk2,"2"*64,"stdout",ok=False).stderr
 assert "KEY_REUSE_HOLD" in run(BIN,"prepare",reg,pk1,pk0,"2"*64,"stdout",ok=False).stderr
 # Signed proposal from retired key must not silently replace the current identity.
 assert "EXPECTED_HIGHWATER_STALE_HOLD" in rotate(reg,pk0,pk1,trans1,oldsig1,newsig1,nonce1,start,ok=False).stderr
 nonce2="2"*64;second_head=head(reg)
 trans2=prepare(reg,pk1,pk2,nonce2,"t2")
 sig2old=sign(sk1,trans2,"t2-old");sig2new=sign(sk2,trans2,"t2-new")
 assert "DUAL_SIGNED_ROTATION_HOLD" in rotate(reg,pk1,pk2,trans2,sig2old,sig2new,nonce2,second_head).stdout
 latest=cap(reg,"latest")
 assert "RETIRED_KEY_QUARANTINED_HOLD" in run(BIN,"authorize",reg,pk1,latest,ok=False).stderr
 assert "RETIRED_KEY_QUARANTINED_HOLD" in run(BIN,"authorize",reg,pk0,latest,ok=False).stderr
 assert "CURRENT_SOURCE_OWNED_ONLY" in run(BIN,"authorize",reg,pk2,latest).stdout
 assert "rows=3" in run(BIN,"audit",reg).stdout
 log=(reg/"enrollment-rotations.log").read_bytes()
 (reg/"enrollment-rotations.log").write_bytes(b"broken\n")
 assert "LEDGER_SCHEMA_CHAIN_HOLD" in run(BIN,"audit",reg,ok=False).stderr
 (reg/"enrollment-rotations.log").write_bytes(log)
 assert "EXACT_SOURCE_OWNED" in run(BIN,"readback",reg,latest).stdout
 # Self-consistent single-controller rewrite, including replacing source-owned outside anchor.
 rewritten=root/"rewritten";rewritten.mkdir()
 assert "SOURCE_OWNED_ENROLLMENT_HOLD" in run(BIN,"enroll",rewritten,"controller_alpha",attacker_pk).stdout
 forged_anchor=cap(rewritten,"forged")
 assert "CURRENT_SOURCE_OWNED_ONLY" in run(BIN,"authorize",rewritten,attacker_pk,forged_anchor).stdout
 assert "independent_witnesses=0" in run(BIN,"audit",rewritten).stdout
 assert "DETACHED_HIGHWATER_CHANGED_HOLD" in run(BIN,"readback",rewritten,latest,ok=False).stderr
 assert "DETACHED_HIGHWATER_CHANGED_HOLD" in run(BIN,"readback",reg,forged_anchor,ok=False).stderr
 evidence={"schema":"sapphon-315-dual-signed-rotation-v1",
  "native_rust_tests":True,"enrollment_once":True,"dual_ed25519_rotation":True,
  "old_signature_required":True,"new_signature_required":True,
  "stale_expected_highwater_denied":True,"mutated_proposal_denied":True,
  "retired_key_quarantined_across_rotations":True,"reused_old_key_denied":True,
  "detached_highwater_detects_rollback_or_rewrite":True,
  "tampered_ledger_rejected":True,
  "controller_rewrites_registry_and_anchor_locally":True,
  "independently_authenticated_controller":False,
  "independent_witnesses":0,"quorum_authority":"NONE",
  "admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>2:
  out=pathlib.Path(sys.argv[2]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_315_DUAL_SIGNED_ROTATION_HOLD")
