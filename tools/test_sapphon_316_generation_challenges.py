#!/usr/bin/env python3
"""SAPPHON-316: generation-bound signed challenges, retired-key replay and total pin rewriting.
Source-owned simulation; no independently authenticated custodian or quorum.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py <rust316> <rust315> [evidence]")
B316,B315=[pathlib.Path(x).resolve() for x in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(v) for v in args],text=True,capture_output=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon316-") as tmp:
 root=pathlib.Path(tmp)
 rotation=root/"rotations";rotation.mkdir()
 used=root/"consumed-challenges";used.mkdir()
 def key(label):
  priv=root/(label+".priv");pub=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",priv)
  run("openssl","pkey","-in",priv,"-pubout","-out",pub)
  return priv,pub
 def anchor(b,registry,label):
  path=root/(label+".anchor")
  path.write_text(run(b,"capture",registry,"stdout").stdout)
  return path
 def sign(keyfile,document,label):
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",keyfile,"-in",document,"-out",sig)
  return sig
 def rotation_head():return run(B315,"audit",rotation).stdout.split("head=")[1].split("|")[0]
 def rotate(old_priv,old_pub,new_priv,new_pub,nonce,label):
  expected=rotation_head()
  trans=root/(label+".transition")
  trans.write_text(run(B315,"prepare",rotation,old_pub,new_pub,nonce,"stdout").stdout)
  old_sig=sign(old_priv,trans,label+"-old")
  new_sig=sign(new_priv,trans,label+"-new")
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",rotation,old_pub,new_pub,trans,old_sig,new_sig,nonce,expected).stdout
 def message(reg,pub,pin,nonce,label):
  path=root/(label+".challenge")
  path.write_text(run(B316,"prepare",B315,reg,pub,pin,nonce,"stdout").stdout)
  return path
 def consume(reg,pub,pin,challenge,signature,nonce,history=used,ok=True):
  return run(B316,"consume",history,B315,reg,pub,pin,challenge,signature,nonce,ok=ok)
 priv0,pub0=key("A");priv1,pub1=key("B");priv2,pub2=key("C")
 run(B315,"enroll",rotation,"controller_alpha",pub0)
 anchor0=anchor(B315,rotation,"rot0")
 nonce="1"*64
 challenge0=message(rotation,pub0,anchor0,nonce,"first")
 signature0=sign(priv0,challenge0,"first")
 first=consume(rotation,pub0,anchor0,challenge0,signature0,nonce).stdout
 assert "GENERATION_PINNED_SIGNED_NONCE_RETAINED" in first and "generation=1" in first
 used0=anchor(B316,used,"used0")
 assert "EXACT_SOURCE_OWNED" in run(B316,"readback",used,used0).stdout
 assert "CHALLENGE_REPLAY_ACROSS_GENERATIONS_HOLD" in consume(rotation,pub0,anchor0,challenge0,signature0,nonce,ok=False).stderr
 rotate(priv0,pub0,priv1,pub1,"a"*64,"rotate-A-B")
 anchor1=anchor(B315,rotation,"rot1")
 assert "NATIVE315_RETIRED_OR_STALE_KEY_HOLD" in consume(rotation,pub0,anchor1,challenge0,signature0,"3"*64,ok=False).stderr
 assert "NATIVE315_RETIRED_OR_STALE_KEY_HOLD" in run(B316,"prepare",B315,rotation,pub0,anchor1,"2"*64,"stdout",ok=False).stderr
 assert "CHALLENGE_REPLAY_ACROSS_GENERATIONS_HOLD" in consume(rotation,pub0,anchor0,challenge0,signature0,nonce,ok=False).stderr
 assert "NATIVE315_RETIRED_OR_STALE_KEY_HOLD" in run(B316,"prepare",B315,rotation,pub1,anchor0,"2"*64,"stdout",ok=False).stderr
 nonce2="2"*64
 challenge1=message(rotation,pub1,anchor1,nonce2,"second")
 signature1=sign(priv1,challenge1,"second")
 assert "GENERATION_PINNED_SIGNED_NONCE_RETAINED" in consume(rotation,pub1,anchor1,challenge1,signature1,nonce2).stdout
 assert "rows=2" in run(B316,"audit",used).stdout
 used1=anchor(B316,used,"used1")
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B316,"readback",used,used0,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(B316,"readback",used,used1).stdout
 assert "CHALLENGE_REPLAY_ACROSS_GENERATIONS_HOLD" in consume(rotation,pub1,anchor1,challenge1,signature1,nonce2,ok=False).stderr
 nonce3="3"*64
 candidate=message(rotation,pub1,anchor1,nonce3,"candidate")
 forged_sig=sign(priv0,candidate,"retired-key-signature")
 assert "GENERATION_SIGNATURE_INVALID_HOLD" in consume(rotation,pub1,anchor1,candidate,forged_sig,nonce3,ok=False).stderr
 assert "CHALLENGE_GENERATION_OR_NONCE_MISMATCH_HOLD" in consume(rotation,pub1,anchor1,challenge1,signature1,nonce3,ok=False).stderr
 rotate(priv1,pub1,priv2,pub2,"b"*64,"rotate-B-C")
 anchor2=anchor(B315,rotation,"rot2")
 assert "NATIVE315_RETIRED_OR_STALE_KEY_HOLD" in consume(rotation,pub1,anchor2,candidate,forged_sig,nonce3,ok=False).stderr
 latest=message(rotation,pub2,anchor2,nonce3,"third")
 latest_sig=sign(priv2,latest,"third")
 third=consume(rotation,pub2,anchor2,latest,latest_sig,nonce3).stdout
 assert "generation=3" in third and "rows=3" in run(B316,"audit",used).stdout
 used2=anchor(B316,used,"used2")
 assert "EXACT_SOURCE_OWNED" in run(B316,"readback",used,used2).stdout
 # Preserve the original rotation and consumption anchors outside the local rewrite.
 compromised=root/"compromised";compromised.mkdir()
 attacker_priv,attacker_pub=key("attacker")
 run(B315,"enroll",compromised,"controller_alpha",attacker_pub)
 compromised_anchor=anchor(B315,compromised,"compromised-rotation")
 compromised_used=root/"compromised-used";compromised_used.mkdir()
 attacker_nonce="f"*64
 attacker_message=message(compromised,attacker_pub,compromised_anchor,attacker_nonce,"attacker")
 attacker_sig=sign(attacker_priv,attacker_message,"attacker")
 assert "GENERATION_PINNED_SIGNED_NONCE_RETAINED" in consume(compromised,attacker_pub,compromised_anchor,attacker_message,attacker_sig,attacker_nonce,history=compromised_used).stdout
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B315,"readback",compromised,anchor2,ok=False).stderr
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B316,"readback",compromised_used,used2,ok=False).stderr
 replaced_anchor=anchor(B316,compromised_used,"attacker-used")
 assert "EXACT_SOURCE_OWNED" in run(B316,"readback",compromised_used,replaced_anchor).stdout
 assert "independent_witnesses=0" in run(B316,"audit",compromised_used).stdout
 output={"schema":"sapphon-316-generation-pinned-replay-v1",
 "real_ed25519_current_generation_signature":True,"generation_1_2_3":True,
 "retired_key_signature_rejected":True,"stale_rotation_anchor_rejected":True,
 "nonce_replay_across_generation_and_restart_rejected":True,
 "signature_generation_mismatch_rejected":True,
 "detached_consumption_highwater_detects_rollback":True,
 "retained_rotation_and_consumption_anchors_detect_substitution":True,
 "coordinated_replacement_of_registry_and_all_local_pins_escapes_local_detection":True,
 "independently_authenticated_custody":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  p=pathlib.Path(sys.argv[3]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(output,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_316_GENERATION_PINNED_CHALLENGES_HOLD")
