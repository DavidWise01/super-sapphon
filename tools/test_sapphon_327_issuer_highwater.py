#!/usr/bin/env python3
"""SAPPHON-327: real two-party Ed25519 issuer key rotations and original-source prefix retention.
Caller-held checkpoints are not separately authenticated external custody.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py b327 b315 [evidence]")
B327,B315=[pathlib.Path(s).resolve() for s in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],text=True,capture_output=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon327-") as t:
 root=pathlib.Path(t);registry=root/"issuer";registry.mkdir()
 def key(name):
  sk=root/(name+".private");pub=root/(name+".public")
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pub)
  return sk,pub
 def sign(sk,doc,label):
  file=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",sk,"-in",doc,"-out",file)
  return file
 def head(reg=registry):
  return run(B315,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def tip(reg,label):
  file=root/(label+".anchor");file.write_text(run(B315,"capture",reg,"stdout").stdout);return file
 def cp(reg,anchor,label,nonce="d"*64):
  file=root/(label+".checkpoint")
  file.write_text(run(B327,"capture",B315,reg,anchor,nonce,"stdout").stdout)
  return file
 def check(checkpoint,reg,anchor,nonce="d"*64,ok=True):
  return run(B327,"verify",checkpoint,B315,reg,anchor,nonce,ok=ok)
 def rotate(oldsk,oldpub,newsk,newpub,nonce,label):
  old_head=head()
  trans=root/(label+".transition")
  trans.write_text(run(B315,"prepare",registry,oldpub,newpub,nonce,"stdout").stdout)
  old_sig=sign(oldsk,trans,label+"-old");new_sig=sign(newsk,trans,label+"-new")
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",registry,oldpub,newpub,trans,old_sig,new_sig,nonce,old_head).stdout
 sk_a,pub_a=key("A");sk_b,pub_b=key("B");sk_c,pub_c=key("C");sk_h,pub_h=key("hostile")
 run(B315,"enroll",registry,"issuer_alpha",pub_a)
 tip_a=tip(registry,"head-A")
 freeze_a=cp(registry,tip_a,"freeze-A")
 exact=check(freeze_a,registry,tip_a).stdout
 assert "EXACT_ISSUER_HISTORY_HOLD" in exact and "frozen_rows=1" in exact
 assert "independent_witnesses=0" in exact and "recovery_authorized=false" in exact
 rotate(sk_a,pub_a,sk_b,pub_b,"1"*64,"A-B")
 tip_b=tip(registry,"head-B")
 descendant=check(freeze_a,registry,tip_b).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in descendant
 assert "current_rows=2" in descendant
 freeze_b=cp(registry,tip_b,"freeze-B")
 assert "EXACT_ISSUER_HISTORY_HOLD" in check(freeze_b,registry,tip_b).stdout
 assert "SESSION_CHALLENGE_MISMATCH_HOLD" in check(freeze_a,registry,tip_b,"e"*64,ok=False).stderr
 assert "NATIVE315_readback_REJECTED_HOLD" in check(freeze_a,registry,tip_a,ok=False).stderr
 rotate(sk_b,pub_b,sk_c,pub_c,"2"*64,"B-C")
 tip_c=tip(registry,"head-C")
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in check(freeze_a,registry,tip_c).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in check(freeze_b,registry,tip_c).stdout
 original=(registry/"enrollment-rotations.log").read_bytes()
 # Source-controller rollback can satisfy old local tips, but violates newer retained highwater.
 (registry/"enrollment-rotations.log").write_bytes(b"".join(original.splitlines(keepends=True)[:1]))
 rolled=tip(registry,"rolled-to-A")
 assert "ISSUER_REGISTRY_ROLLBACK_HOLD" in check(freeze_b,registry,rolled,ok=False).stderr
 assert "NATIVE315_readback_REJECTED_HOLD" in check(freeze_b,registry,tip_c,ok=False).stderr
 (registry/"enrollment-rotations.log").write_bytes(original)
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in check(freeze_b,registry,tip_c).stdout
 # Fully self-hashed alternate issuer history can pass its own local audit and new pins.
 hostile=root/"rewritten-registry";hostile.mkdir()
 run(B315,"enroll",hostile,"issuer_alpha",pub_h)
 hostile_tip=tip(hostile,"hostile-head")
 assert "VALID_SOURCE_OWNED" in run(B315,"audit",hostile).stdout
 assert "ISSUER_ROTATION_ANCESTRY_REWRITTEN_HOLD" in check(freeze_a,hostile,hostile_tip,ok=False).stderr
 assert "ISSUER_REGISTRY_ROLLBACK_HOLD" in check(freeze_b,hostile,hostile_tip,ok=False).stderr
 replaced_freeze=cp(hostile,hostile_tip,"hostile-frozen")
 rewritten=check(replaced_freeze,hostile,hostile_tip).stdout
 assert "EXACT_ISSUER_HISTORY_HOLD" in rewritten
 assert "independent_witnesses=0" in rewritten and "decision=HOLD" in rewritten
 # A forged source-owned anchor is not accepted against the original archive.
 assert "NATIVE315_readback_REJECTED_HOLD" in check(freeze_a,registry,hostile_tip,ok=False).stderr
 # Tampered original freeze cannot rewrite an original signed checkpoint without a changed seal.
 tampered=root/"tampered-checkpoint"
 tampered.write_text(freeze_a.read_text().replace("prefix_sha256=","rewritten_prefix=",1))
 assert "CHECKPOINT_HASH_MISSING_HOLD" in check(tampered,registry,tip_c,ok=False).stderr
 evidence={
  "schema":"sapphon-327-issuer-rotation-prefix-v1",
  "real_ed25519_dual_signed_rotations":True,
  "original_issuer_checkpoint_exact":True,
  "rotation_1_to_2_to_3_append_only":True,
  "stale_issuer_current_tip_rejected":True,
  "old_anchor_against_latest_history_rejected":True,
  "historical_issuer_rollback_detected":True,
  "issuer_rewrite_detected_against_unchanged_original":True,
  "attacker_rewritten_registry_and_local_checkpoint_pass":True,
  "tampered_frozen_checkpoint_rejected":True,
  "separate_external_custody_authenticated":False,
  "independent_witnesses":0,"quorum_authority":"NONE",
  "admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  p=pathlib.Path(sys.argv[3]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_327_ISSUER_PREFIX_RECONCILIATION_HOLD")
