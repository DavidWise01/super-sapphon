#!/usr/bin/env python3
"""SAPPHON-306 detached signed receipt exchange over native 304/305 issuance ancestry."""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage test b306 b305 b304 [evidence]")
B306,B305,B304=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon306-") as tmp:
 root=pathlib.Path(tmp);registry=root/"issuance";registry.mkdir()
 pin=root/"pin";pin.write_text("SOURCE_OWNED|independence=UNVERIFIED\n")
 lineage_nonce="c"*64;custody_nonce="d"*64
 def issue(target,who,nonce):
  assert "CHALLENGE_ISSUED_SOURCE_OWNED" in run(B304,"issue",target,pin,who,nonce).stdout
 def anchor(target,label):
  p=root/(label+".anchor");p.write_text(run(B304,"capture",target,"stdout").stdout);return p
 def cp(target,tip,label):
  p=root/(label+".checkpoint")
  p.write_text(run(B305,"capture",B304,target,tip,lineage_nonce,"stdout").stdout)
  return p
 def make_key(label):
  priv=root/(label+".key");pub=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",priv)
  run("openssl","pkey","-in",priv,"-pubout","-out",pub)
  return priv,pub
 def signed(label,checkpoint,private,public,controller,challenge=custody_nonce):
  receipt=root/(label+".receipt")
  receipt.write_text(run(B306,"receipt",checkpoint,public,controller,challenge,"stdout").stdout)
  signature=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",receipt,"-out",signature)
  return checkpoint,receipt,signature,public
 def compare(r1,r2,target=registry,tip=None,challenge=custody_nonce,ok=True):
  if tip is None:tip=latest
  return run(B306,"compare",B305,B304,target,tip,*r1,*r2,challenge,ok=ok)
 issue(registry,"controllerA","a"*64)
 first=anchor(registry,"first")
 cp1=cp(registry,first,"first")
 keyA,pubA=make_key("A")
 keyB,pubB=make_key("B")
 a=signed("receipt-A",cp1,keyA,pubA,"controllerA")
 b=signed("receipt-B",cp1,keyB,pubB,"controllerB")
 latest=first
 assert "MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD" in compare(a,b).stdout
 assert "independent_witnesses=0" in compare(a,b).stdout
 assert "quorum_authority=NONE" in compare(a,b).stdout
 assert "MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD" in compare(a,b).stdout
 same_key=signed("same-key",cp1,keyA,pubA,"controllerB")
 assert "SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD" in compare(a,same_key).stdout
 same_label=signed("same-label",cp1,keyB,pubB,"controllerA")
 assert "SAME_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD" in compare(a,same_label).stdout
 assert "RECEIPT_PIN_NONCE_OR_DIGEST_MISMATCH_HOLD" in compare(a,b,challenge="e"*64,ok=False).stderr
 forged=list(b);fake=root/"forged.sig";fake.write_bytes(b"0"*64);forged[2]=fake
 assert "SIGNATURE_INVALID_HOLD" in compare(a,forged,ok=False).stderr
 wrongkey=list(b);wrongkey[3]=pubA
 assert "RECEIPT_PIN_NONCE_OR_DIGEST_MISMATCH_HOLD" in compare(a,wrongkey,ok=False).stderr
 # Extend legitimate ledger, retain both valid checkpoints, but no winner.
 issue(registry,"controllerA","b"*64)
 latest=anchor(registry,"extended")
 cp2=cp(registry,latest,"extended")
 later=signed("later",cp2,keyB,pubB,"controllerB")
 output=compare(a,later).stdout
 assert "DISTINCT_VALID_CHECKPOINT_LINEAGES_HOLD" in output
 assert "VALID_APPEND_ONLY_EXTENSION_HOLD" in output
 # Roll back below cp2; the old separately retained current tip must reject.
 (registry/"challenges.log").write_bytes((registry/"challenges.log").read_bytes().splitlines(keepends=True)[0])
 assert "NATIVE305_CHECKPOINT_REJECTED_HOLD" in compare(a,later,tip=first,ok=False).stderr
 # A single controller may rewrite registry and issue fresh receipts under controlled keys.
 rewritten=root/"rewritten";rewritten.mkdir()
 issue(rewritten,"controllerX","f"*64)
 rewrite_anchor=anchor(rewritten,"rewrite")
 replacement_cp=cp(rewritten,rewrite_anchor,"rewrite")
 rA=signed("rewrite-A",replacement_cp,keyA,pubA,"controllerA")
 rB=signed("rewrite-B",replacement_cp,keyB,pubB,"controllerB")
 forged_result=compare(rA,rB,target=rewritten,tip=rewrite_anchor).stdout
 assert "MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD" in forged_result
 assert "independent_witnesses=0" in forged_result and "recovery_authorized=false" in forged_result
 assert "NATIVE305_CHECKPOINT_REJECTED_HOLD" in compare(a,b,target=rewritten,tip=rewrite_anchor,ok=False).stderr
 evidence={"schema":"sapphon-306-detached-receipt-exchange-v1",
 "ed25519_signed_receipts_verified":True,"different_claimed_controllers_compared":True,
 "shared_signing_key_detected":True,"same_controller_label_detected":True,
 "nonce_mismatch_rejected":True,"invalid_signature_rejected":True,"public_key_substitution_rejected":True,
 "different_valid_issuance_lineages_preserved":True,"rollback_rejected":True,
 "shared_controller_can_replace_local_issuance_and_resign":True,
 "external_independent_custody_authenticated":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  p=pathlib.Path(sys.argv[4]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_306_SIGNED_CUSTODY_EXCHANGE_SOURCE_OWNED_HOLD")
