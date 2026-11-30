#!/usr/bin/env python3
"""SAPPHON-317 cross-ledger ancestry with real dual-signed rotations and Ed25519 challenge receipts.
All signers and reference holdings are synthetic. No independent custody authority.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage test.py b317 b316 b315 [evidence]")
B317,B316,B315=[pathlib.Path(v).resolve() for v in sys.argv[1:4]]
def run(*args,ok=True):
 p=subprocess.run([str(v) for v in args],text=True,capture_output=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon317-") as t:
 root=pathlib.Path(t);rotation=root/"rotation";rotation.mkdir();challenges=root/"challenges";challenges.mkdir()
 def key(label):
  secret=root/(label+".key");public=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",secret)
  run("openssl","pkey","-in",secret,"-pubout","-out",public)
  return secret,public
 def signed(keyfile,document,label):
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",keyfile,"-in",document,"-out",sig)
  return sig
 def anchor(binary,reg,label):
  p=root/(label+".anchor");p.write_text(run(binary,"capture",reg,"stdout").stdout);return p
 def rotation_head():
  return run(B315,"audit",rotation).stdout.split("head=")[1].split("|")[0]
 def rotate(priv0,pub0,priv1,pub1,nonce,label):
  t=root/(label+".transition")
  t.write_text(run(B315,"prepare",rotation,pub0,pub1,nonce,"stdout").stdout)
  s0=signed(priv0,t,label+"-old");s1=signed(priv1,t,label+"-new")
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",rotation,pub0,pub1,t,s0,s1,nonce,rotation_head()).stdout
 def consume(priv,pub,rotation_anchor,nonce,label):
  msg=root/(label+".challenge")
  msg.write_text(run(B316,"prepare",B315,rotation,pub,rotation_anchor,nonce,"stdout").stdout)
  sig=signed(priv,msg,label)
  assert "GENERATION_PINNED_SIGNED_NONCE_RETAINED" in run(B316,"consume",challenges,B315,rotation,pub,rotation_anchor,msg,sig,nonce).stdout
 def checkpoint(rot,rat,chall,cat,label,nonce="d"*64):
  out=root/(label+".frozen")
  out.write_text(run(B317,"capture",B315,rot,rat,B316,chall,cat,nonce,"stdout").stdout)
  return out
 def verify(cp,rot,rat,chall,cat,nonce="d"*64,ok=True):
  return run(B317,"verify",cp,B315,rot,rat,B316,chall,cat,nonce,ok=ok)
 priv_a,pub_a=key("A");priv_b,pub_b=key("B");priv_c,pub_c=key("C")
 run(B315,"enroll",rotation,"controller_alpha",pub_a)
 rotation_anchor1=anchor(B315,rotation,"rot1")
 consume(priv_a,pub_a,rotation_anchor1,"1"*64,"first")
 challenge_anchor1=anchor(B316,challenges,"challenge1")
 frozen=checkpoint(rotation,rotation_anchor1,challenges,challenge_anchor1,"initial")
 assert "EXACT_DUAL_HIGHWATER_HOLD" in verify(frozen,rotation,rotation_anchor1,challenges,challenge_anchor1).stdout
 rotate(priv_a,pub_a,priv_b,pub_b,"a"*64,"rotate-AB")
 rotation_anchor2=anchor(B315,rotation,"rot2")
 consume(priv_b,pub_b,rotation_anchor2,"2"*64,"second")
 challenge_anchor2=anchor(B316,challenges,"challenge2")
 extended=verify(frozen,rotation,rotation_anchor2,challenges,challenge_anchor2).stdout
 assert "DUAL_APPEND_ONLY_EXTENSION_HOLD" in extended
 assert "rotation_rows_current=2" in extended and "challenge_rows_current=2" in extended
 frozen2=checkpoint(rotation,rotation_anchor2,challenges,challenge_anchor2,"second")
 assert "EXACT_DUAL_HIGHWATER_HOLD" in verify(frozen2,rotation,rotation_anchor2,challenges,challenge_anchor2).stdout
 assert "CHALLENGE_MISMATCH_HOLD" in verify(frozen2,rotation,rotation_anchor2,challenges,challenge_anchor2,nonce="e"*64,ok=False).stderr
 rotate(priv_b,pub_b,priv_c,pub_c,"b"*64,"rotate-BC")
 rotation_anchor3=anchor(B315,rotation,"rot3")
 consume(priv_c,pub_c,rotation_anchor3,"3"*64,"third")
 challenge_anchor3=anchor(B316,challenges,"challenge3")
 assert "DUAL_APPEND_ONLY_EXTENSION_HOLD" in verify(frozen2,rotation,rotation_anchor3,challenges,challenge_anchor3).stdout
 # Full local history still passes SAPPHON315/316; old detached references detect rollback.
 old_rotation=(rotation/"enrollment-rotations.log").read_bytes()
 old_challenges=(challenges/"signed-generations.log").read_bytes()
 (rotation/"enrollment-rotations.log").write_bytes(old_rotation.splitlines(keepends=True)[0])
 assert "315_NATIVE_readback_REJECTED_HOLD" in verify(frozen2,rotation,rotation_anchor3,challenges,challenge_anchor3,ok=False).stderr
 (rotation/"enrollment-rotations.log").write_bytes(old_rotation)
 (challenges/"signed-generations.log").write_bytes(old_challenges.splitlines(keepends=True)[0])
 assert "316_NATIVE_readback_REJECTED_HOLD" in verify(frozen2,rotation,rotation_anchor3,challenges,challenge_anchor3,ok=False).stderr
 (challenges/"signed-generations.log").write_bytes(old_challenges)
 assert "DUAL_APPEND_ONLY_EXTENSION_HOLD" in verify(frozen,rotation,rotation_anchor3,challenges,challenge_anchor3).stdout
 # One controller may replace BOTH ledgers, both current tips, and even its own checkpoint.
 hostile_rot=root/"hostile-rotation";hostile_rot.mkdir()
 hostile_chall=root/"hostile-challenge";hostile_chall.mkdir()
 attacker_priv,attacker_pub=key("attacker")
 run(B315,"enroll",hostile_rot,"controller_alpha",attacker_pub)
 hostile_rtip=anchor(B315,hostile_rot,"hostile-rotation")
 forged_msg=root/"forged.challenge"
 forged_msg.write_text(run(B316,"prepare",B315,hostile_rot,attacker_pub,hostile_rtip,"f"*64,"stdout").stdout)
 forged_sig=signed(attacker_priv,forged_msg,"forged")
 assert "GENERATION_PINNED_SIGNED_NONCE_RETAINED" in run(B316,"consume",hostile_chall,B315,hostile_rot,attacker_pub,hostile_rtip,forged_msg,forged_sig,"f"*64).stdout
 hostile_ctip=anchor(B316,hostile_chall,"hostile-challenge")
 assert "CROSS_LEDGER_ANCESTRY_SUBSTITUTION_HOLD" in verify(frozen,hostile_rot,hostile_rtip,hostile_chall,hostile_ctip,ok=False).stderr
 forged_freeze=checkpoint(hostile_rot,hostile_rtip,hostile_chall,hostile_ctip,"forged")
 forged_result=verify(forged_freeze,hostile_rot,hostile_rtip,hostile_chall,hostile_ctip).stdout
 assert "EXACT_DUAL_HIGHWATER_HOLD" in forged_result and "independent_witnesses=0" in forged_result
 assert "recovery_authorized=false" in forged_result
 tampered=root/"tampered.freeze"
 tampered.write_text(frozen.read_text().replace("rotation_prefix=","fake_rotation_prefix=",1))
 assert "FREEZE_HASH_FIELD_HOLD" in verify(tampered,rotation,rotation_anchor3,challenges,challenge_anchor3,ok=False).stderr
 evidence={"schema":"sapphon-317-dual-ledger-historical-prefix-v1",
 "native_315_316_validated":True,"real_ed25519_signed_generations":True,
 "exact_two_ledgers":True,"dual_append_only_extension":True,
 "nonce_mismatch_rejected":True,"rotation_rollback_detected":True,
 "challenge_rollback_detected":True,"altered_freeze_rejected":True,
 "two_ledgers_rewritten_detected_against_original_freeze":True,
 "coordinated_rewrite_of_both_ledgers_and_retained_freeze_escapes_local_detection":True,
 "independent_custody_authenticated":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  path=pathlib.Path(sys.argv[4]);path.parent.mkdir(parents=True,exist_ok=True)
  path.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_317_DUAL_LEDGER_PINNED_ANCESTRY_HOLD")
