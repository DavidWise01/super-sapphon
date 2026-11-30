#!/usr/bin/env python3
"""SAPPHON-318 paired genuine Ed25519 receipts over native 315/316/317 dual-ledger freeze.
All keys and controllers are CI-generated: NO independently verified custody.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b318 b317 b316 b315 [evidence]")
B318,B317,B316,B315=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
def digest(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],text=True,capture_output=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon318-") as temp:
 root=pathlib.Path(temp)
 def kp(name):
  private=root/(name+".private");public=root/(name+".public")
  run("openssl","genpkey","-algorithm","ED25519","-out",private)
  run("openssl","pkey","-in",private,"-pubout","-out",public)
  return private,public
 def signature(priv,document,name):
  p=root/(name+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",priv,"-in",document,"-out",p)
  return p
 def anchor(binary,registry,name):
  p=root/(name+".anchor");p.write_text(run(binary,"capture",registry,"stdout").stdout);return p
 def world(name):
  rot=root/(name+"-rot");rot.mkdir()
  ch=root/(name+"-ch");ch.mkdir()
  sk,pub=kp(name+"-active")
  run(B315,"enroll",rot,"controller_alpha",pub)
  rot_anchor=anchor(B315,rot,name+"-rot")
  ch_file=root/(name+"-challenge")
  ch_file.write_text(run(B316,"prepare",B315,rot,pub,rot_anchor,"1"*64,"stdout").stdout)
  signed=signature(sk,ch_file,name+"-challenge")
  run(B316,"consume",ch,B315,rot,pub,rot_anchor,ch_file,signed,"1"*64)
  ch_anchor=anchor(B316,ch,name+"-ch")
  freeze=root/(name+"-dual.freeze")
  freeze.write_text(run(B317,"capture",B315,rot,rot_anchor,B316,ch,ch_anchor,"d"*64,"stdout").stdout)
  return rot,rot_anchor,ch,ch_anchor,freeze
 def receipt(label,freeze,secret,public,controller="holder"):
  p=root/(label+".receipt")
  p.write_text(run(B318,"receipt",freeze,public,controller,"d"*64,"stdout").stdout)
  return p,signature(secret,p,label),public,digest(public.read_bytes())
 def compare(w,f,a,b,nonce="d"*64,ok=True):
  rot,rot_a,ch,ch_a,_=w
  return run(B318,"compare",B317,f,B315,rot,rot_a,B316,ch,ch_a,nonce,*a,*b,ok=ok)
 world0=world("initial");frozen=world0[4]
 sa,pa=kp("first-custodian");sb,pb=kp("second-custodian")
 a=receipt("first",frozen,sa,pa,"claimed_A")
 b=receipt("second",frozen,sb,pb,"claimed_B")
 verified=compare(world0,frozen,a,b).stdout
 assert "TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD" in verified
 assert "signatures=VALID_ED25519_TWO" in verified
 assert "dual_ledger_ancestry=EXACT_DUAL_HIGHWATER_HOLD" in verified
 assert "independent_witnesses=0" in verified and "recovery_authorized=false" in verified
 # Both distinct labels from one signing key do not provide independence.
 shared=receipt("same-key",frozen,sa,pa,"claimed_B")
 assert "SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD" in compare(world0,frozen,a,shared).stdout
 same_label=receipt("same-label",frozen,sb,pb,"claimed_A")
 assert "DUPLICATE_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD" in compare(world0,frozen,a,same_label).stdout
 assert "NATIVE317_DUAL_LEDGER_ANCESTRY_REJECTED_HOLD" in compare(world0,frozen,a,b,nonce="e"*64,ok=False).stderr
 forged_sig=root/"forged.sig";forged_sig.write_bytes(b"x"*64)
 assert "ED25519_SIGNATURE_INVALID_HOLD" in compare(world0,frozen,a,(b[0],forged_sig,b[2],b[3]),ok=False).stderr
 assert "PINNED_KEY_REPLACED_HOLD" in compare(world0,frozen,a,(b[0],b[1],pa,b[3]),ok=False).stderr
 changed_receipt=root/"changed.receipt"
 changed_receipt.write_text(b[0].read_text().replace("challenge=","wrong_challenge=",1))
 assert "RECEIPT_CHALLENGE_OR_FREEZE_MISMATCH_HOLD" in compare(world0,frozen,a,(changed_receipt,b[1],pb,b[3]),ok=False).stderr
 # A regenerated source-owned ledger and frozen checkpoint invalidate retained old signed receipts.
 compromised=world("coordinated-replacement")
 forged_freeze=compromised[4]
 assert "NATIVE317_DUAL_LEDGER_ANCESTRY_REJECTED_HOLD" in compare(compromised,frozen,a,b,ok=False).stderr
 assert "RECEIPT_CHALLENGE_OR_FREEZE_MISMATCH_HOLD" in compare(compromised,forged_freeze,a,b,ok=False).stderr
 # When one controller controls both keys and all reference material it can re-sign a new world.
 forged_a=receipt("attacker-receipt-a",forged_freeze,sa,pa,"claimed_A")
 forged_b=receipt("attacker-receipt-b",forged_freeze,sb,pb,"claimed_B")
 outcome=compare(compromised,forged_freeze,forged_a,forged_b).stdout
 assert "TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD" in outcome
 assert "independent_witnesses=0" in outcome and "quorum_authority=NONE" in outcome
 # Substitution of the supposedly retained keys is detectable when fingerprints remain fixed.
 attacker_sk,attacker_pub=kp("new-signing-identity")
 attacker_b=receipt("attacker-substitution",forged_freeze,attacker_sk,attacker_pub,"claimed_B")
 assert "PINNED_KEY_REPLACED_HOLD" in compare(compromised,forged_freeze,forged_a,(attacker_b[0],attacker_b[1],attacker_b[2],b[3]),ok=False).stderr
 # But caller can rewrite its trusted key pins too. Still no independent authority.
 assert "TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD" in compare(compromised,forged_freeze,forged_a,attacker_b).stdout
 evidence={"schema":"sapphon-318-two-signed-source-owned-receipts-v1",
  "native_315_316_317_full_ancestry":True,
  "two_real_ed25519_signatures":True,
  "distinct_signers_without_independence":True,
  "shared_key_detected":True,"duplicate_controller_label_detected":True,
  "nonce_mismatch_rejected":True,"signature_forgery_rejected":True,
  "fixed_public_key_fingerprint_rejects_substitution":True,
  "changed_receipt_bytes_rejected":True,
  "old_signed_receipts_rejected_against_rewritten_world":True,
  "fully_resigned_world_with_both_local_signers_passes":True,
  "attacker_key_plus_replaced_pin_passes":True,
  "independently_authenticated_external_custodians":False,
  "independent_witnesses":0,"quorum_authority":"NONE","admission":"DENY",
  "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  p=pathlib.Path(sys.argv[5]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_318_TWO_SIGNED_CUSTODY_CLAIMS_HOLD")
