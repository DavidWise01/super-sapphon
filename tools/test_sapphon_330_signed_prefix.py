#!/usr/bin/env python3
"""SAPPHON-328 source-owned dual-prefix qualification with real Ed25519 issuer rotations.
Minority challenge rows are synthetic, SHA-256-valid structural fixtures, not new signatures.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<7:raise SystemExit("usage b330 b329 b328 b327 b315 b324 [evidence]")
B330,B329,B328,B327,B315,B324=[pathlib.Path(x).resolve() for x in sys.argv[1:7]]
def sha(data):return hashlib.sha256(data).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((tuple(str(a) for a in args),p.returncode,p.stdout,p.stderr))
 return p
def rows(nonces,variant="initial",freeze="f"*64):
 prior="0"*64;out=b""
 for i,nonce in enumerate(nonces,1):
  body="|".join(["SAPPHON324","1",str(i),nonce,freeze,sha(f"{variant}:{i}".encode()),prior])
  prior=sha(body.encode());out+=(body+"|"+prior+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon328-") as temp:
 root=pathlib.Path(temp);issuer=root/"issuer";issuer.mkdir();minor=root/"minor";minor.mkdir()
 challenge="d"*64
 def kp(label):
  private=root/(label+".sk");public=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",private)
  run("openssl","pkey","-in",private,"-pubout","-out",public)
  return private,public
 def sign(sk,doc,label):
  sig=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",sk,"-in",doc,"-out",sig)
  return sig
 def anchor(bin,reg,label):
  file=root/(label+".anchor")
  file.write_text(run(bin,"capture",reg,"stdout").stdout)
  return file
 def issuer_cp(reg,tip,label):
  out=root/(label+".issuer327")
  out.write_text(run(B327,"capture",B315,reg,tip,challenge,"stdout").stdout)
  return out
 def freeze(cp,issuer_reg,issuer_tip,minor_reg,minor_tip,label):
  out=root/(label+".dual328")
  out.write_text(run(B328,"capture",B327,cp,B315,issuer_reg,issuer_tip,B324,minor_reg,minor_tip,challenge,"stdout").stdout)
  return out
 def verify(cp328,cp327,issuer_reg,issuer_tip,minor_reg,minor_tip,ok=True):
  return run(B328,"verify",cp328,B327,cp327,B315,issuer_reg,issuer_tip,B324,minor_reg,minor_tip,challenge,ok=ok)
 def rotate(reg,oldsk,oldpk,newsk,newpk,nonce,label):
  h=run(B315,"audit",reg).stdout.split("head=")[1].split("|")[0]
  transition=root/(label+".transition")
  transition.write_text(run(B315,"prepare",reg,oldpk,newpk,nonce,"stdout").stdout)
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",reg,oldpk,newpk,transition,
   sign(oldsk,transition,label+"-old"),sign(newsk,transition,label+"-new"),nonce,h).stdout
  return anchor(B315,reg,label+"-issuer")
 def install_minor(reg,nonces,variant="initial"):
  (reg/"minority-challenges.log").write_bytes(rows(nonces,variant))
 sk_a,pk_a=kp("issuer-a");sk_b,pk_b=kp("issuer-b");sk_c,pk_c=kp("issuer-c");sk_x,pk_x=kp("attacker")
 run(B315,"enroll",issuer,"issuer_alpha",pk_a)
 issuer_tip_a=anchor(B315,issuer,"issuer-a")
 cp_a=issuer_cp(issuer,issuer_tip_a,"issuer-a")
 install_minor(minor,["1"*64]);minor_tip_1=anchor(B324,minor,"minority-one")
 dual_1=freeze(cp_a,issuer,issuer_tip_a,minor,minor_tip_1,"first")
 signed_registry=root/"signed-dual";signed_registry.mkdir()
 def signed_head(reg=signed_registry):
  return run(B329,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def signed_tip(reg,label):
  p=root/(label+".signed-tip")
  p.write_text(run(B329,"capture",reg,"stdout").stdout)
  return p
 def consume(cp328,cp327,issuer_reg,issuer_tip,minor_reg,minor_tip,pub,priv,nonce,
             reg=signed_registry,old_head=None,pubpin=None,cppin=None,signature_key=None,ok=True):
  previous=signed_head(reg) if old_head is None else old_head
  pubpin=sha(pub.read_bytes()) if pubpin is None else pubpin
  cppin=sha(cp328.read_bytes()) if cppin is None else cppin
  name="consumed-"+nonce[:3]+"-"+str(len(list(root.glob("consumed-*.msg"))))
  msg=root/(name+".msg")
  msg.write_text(run(B329,"issue",pub,cp328,previous,nonce,"stdout").stdout)
  sig=sign(priv if signature_key is None else signature_key,msg,name)
  return run(B329,"consume",reg,previous,B328,cp328,B327,cp327,B315,issuer_reg,issuer_tip,
             B324,minor_reg,minor_tip,nonce,pub,pubpin,cppin,msg,sig,ok=ok)
 first_signed=consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"4"*64).stdout
 assert "SIGNED_DUAL_CHALLENGE_CONSUMED_HOLD" in first_signed
 assert "independent_witnesses=0" in first_signed
 signed_first_tip=signed_tip(signed_registry,"first")
 def historic_checkpoint(reg,tip,label,nonce="d"*64):
  p=root/(label+".signed330")
  p.write_text(run(B330,"capture",B329,reg,tip,nonce,"stdout").stdout)
  return p
 def historic_verify(cp,reg,tip,nonce="d"*64,ok=True):
  return run(B330,"verify",cp,B329,reg,tip,nonce,ok=ok)
 original_signed_cp=historic_checkpoint(signed_registry,signed_first_tip,"original")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in historic_verify(original_signed_cp,signed_registry,signed_first_tip).stdout
 assert "SESSION_CHALLENGE_MISMATCH_HOLD" in historic_verify(original_signed_cp,signed_registry,signed_first_tip,"e"*64,ok=False).stderr

 assert "EXACT_SOURCE_OWNED" in run(B329,"readback",signed_registry,signed_first_tip).stdout
 assert "SIGNED_CHALLENGE_REPLAY_HOLD" in consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"4"*64,ok=False).stderr
 assert "ISSUER_ED25519_SIGNATURE_INVALID_HOLD" in consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"5"*64,signature_key=sk_x,ok=False).stderr
 assert "ISSUER_KEY_PIN_REPLACED_HOLD" in consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"5"*64,pubpin="f"*64,ok=False).stderr
 assert "DUAL_CHECKPOINT_PIN_REPLACED_HOLD" in consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"5"*64,cppin="e"*64,ok=False).stderr
 assert "EXPECTED_CHALLENGE_HIGHWATER_STALE_HOLD" in consume(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1,pk_a,sk_a,"5"*64,old_head="0"*64,ok=False).stderr
 first=verify(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1).stdout
 assert "DUAL_REFERENCE_RECONCILED_HOLD" in first and "EXACT_ISSUER_HISTORY_HOLD" in first
 assert "EXACT_MINORITY_PREFIX_HOLD" in first and "independent_witnesses=0" in first
 issuer_tip_b=rotate(issuer,sk_a,pk_a,sk_b,pk_b,"a"*64,"issuer-b")
 install_minor(minor,["1"*64,"2"*64]);minor_tip_2=anchor(B324,minor,"minority-two")
 extended=verify(dual_1,cp_a,issuer,issuer_tip_b,minor,minor_tip_2).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in extended and "APPEND_ONLY_MINORITY_EXTENSION_HOLD" in extended
 dual_2=freeze(cp_a,issuer,issuer_tip_b,minor,minor_tip_2,"second")
 second_signed=consume(dual_2,cp_a,issuer,issuer_tip_b,minor,minor_tip_2,pk_b,sk_b,"6"*64).stdout
 assert "SIGNED_DUAL_CHALLENGE_CONSUMED_HOLD" in second_signed
 assert "rows=2" in run(B329,"audit",signed_registry).stdout
 signed_second_tip=signed_tip(signed_registry,"second")
 assert "APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD" in historic_verify(original_signed_cp,signed_registry,signed_second_tip).stdout
 second_signed_cp=historic_checkpoint(signed_registry,signed_second_tip,"second")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in historic_verify(second_signed_cp,signed_registry,signed_second_tip).stdout
 assert "NATIVE329_READBACK_REJECTED_HOLD" in historic_verify(original_signed_cp,signed_registry,signed_first_tip,ok=False).stderr
 signed_log=signed_registry/"signed-dual-challenges.log"
 original_signed_log=signed_log.read_bytes()
 # A valid local rollback below the second retained checkpoint is rejected.
 signed_log.write_bytes(b"".join(original_signed_log.splitlines(keepends=True)[:1]))
 rollback_signed_tip=signed_tip(signed_registry,"rollback-signed")
 assert "SIGNED_CHALLENGE_ROLLBACK_HOLD" in historic_verify(second_signed_cp,signed_registry,rollback_signed_tip,ok=False).stderr
 signed_log.write_bytes(original_signed_log)
 restored_signed_tip=signed_tip(signed_registry,"restored-signed")
 assert "APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD" in historic_verify(original_signed_cp,signed_registry,restored_signed_tip).stdout
 # A re-signed SHA-256 row chain preserving row count is locally coherent but fails the original prefix.
 def rewrite_receipts(payload,edition):
  previous="0"*64;output=b""
  for n,line in enumerate(payload.decode().splitlines(),1):
   fields=line.split("|")
   fields[4]=sha(f"attacker-cp-{edition}-{n}".encode())
   fields[6]=previous
   body="|".join(fields[:7]);previous=sha(body.encode())
   output+=(body+"|"+previous+"\n").encode()
  return output
 signed_log.write_bytes(rewrite_receipts(original_signed_log,"altered"))
 rewritten_signed_tip=signed_tip(signed_registry,"rewritten-signed")
 assert "SIGNED_CHALLENGE_HISTORICAL_PREFIX_REWRITTEN_HOLD" in historic_verify(second_signed_cp,signed_registry,rewritten_signed_tip,ok=False).stderr
 signed_log.write_bytes(original_signed_log)
 restored_signed_tip=signed_tip(signed_registry,"recovered-signed")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in historic_verify(second_signed_cp,signed_registry,restored_signed_tip).stdout

 assert "DETACHED_CHALLENGE_HIGHWATER_MISMATCH_HOLD" in run(B329,"readback",signed_registry,signed_first_tip,ok=False).stderr
 # Current issuer is B. A is cryptographically valid for itself but retired by native 315.
 assert "ISSUER_RETIRED_OR_ANCHOR_STALE_HOLD" in consume(dual_2,cp_a,issuer,issuer_tip_b,minor,minor_tip_2,pk_a,sk_a,"7"*64,ok=False).stderr

 assert "EXACT_MINORITY_PREFIX_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_b,minor,minor_tip_2).stdout
 issuer_tip_c=rotate(issuer,sk_b,pk_b,sk_c,pk_c,"b"*64,"issuer-c")
 install_minor(minor,["1"*64,"2"*64,"3"*64]);minor_tip_3=anchor(B324,minor,"minority-three")
 latest=verify(dual_2,cp_a,issuer,issuer_tip_c,minor,minor_tip_3).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in latest and "APPEND_ONLY_MINORITY_EXTENSION_HOLD" in latest
 assert "NATIVE_verify_REJECTED_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_a,minor,minor_tip_3,ok=False).stderr
 assert "NATIVE_readback_REJECTED_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_c,minor,minor_tip_1,ok=False).stderr
 # Source-owned minority rollback still locally audits but violates frozen two-row highwater.
 install_minor(minor,["1"*64]);rolled_tip=anchor(B324,minor,"rolled-minority")
 assert "MINORITY_HISTORY_ROLLBACK_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_c,minor,rolled_tip,ok=False).stderr
 install_minor(minor,["1"*64,"2"*64,"3"*64]);minor_tip_3=anchor(B324,minor,"restored-minority")
 # Source rewrites history underneath fresh local current tip. Retained checkpoint rejects.
 install_minor(minor,["1"*64,"2"*64,"3"*64],"resigned")
 modified_tip=anchor(B324,minor,"modified-minority")
 assert "MINORITY_ORIGINAL_PREFIX_REWRITTEN_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_c,minor,modified_tip,ok=False).stderr
 install_minor(minor,["1"*64,"2"*64,"3"*64]);minor_tip_3=anchor(B324,minor,"restored-last")
 assert "DUAL_REFERENCE_RECONCILED_HOLD" in verify(dual_2,cp_a,issuer,issuer_tip_c,minor,minor_tip_3).stdout
 # Entire issuer chain is substituted, including its local current highwater.
 hostile_issuer=root/"hostile-issuer";hostile_issuer.mkdir()
 run(B315,"enroll",hostile_issuer,"issuer_alpha",pk_x)
 hostile_issuer_tip=anchor(B315,hostile_issuer,"hostile-issuer")
 assert "NATIVE_verify_REJECTED_HOLD" in verify(dual_2,cp_a,hostile_issuer,hostile_issuer_tip,minor,minor_tip_3,ok=False).stderr
 # All locally controlled histories and checkpoints rewritten => locally consistent but HOLD.
 hostile_minor=root/"hostile-minor";hostile_minor.mkdir()
 install_minor(hostile_minor,["9"*64,"8"*64],"controlled")
 hostile_minor_tip=anchor(B324,hostile_minor,"hostile-minor")
 hostile_cp=issuer_cp(hostile_issuer,hostile_issuer_tip,"hostile")
 assert "FROZEN_ISSUER_CHECKPOINT_REPLACED_HOLD" in verify(dual_2,hostile_cp,hostile_issuer,hostile_issuer_tip,hostile_minor,hostile_minor_tip,ok=False).stderr
 hostile_dual=freeze(hostile_cp,hostile_issuer,hostile_issuer_tip,hostile_minor,hostile_minor_tip,"hostile")
 # Source-owned signed ledger can also be freshly created with fully replaced local pins.
 hostile_signed=root/"hostile-signed-dual";hostile_signed.mkdir()
 assert "NATIVE328_DUAL_ANCESTRY_REJECTED_HOLD" in consume(dual_2,cp_a,hostile_issuer,hostile_issuer_tip,minor,minor_tip_3,pk_x,sk_x,"8"*64,ok=False).stderr

 locally_valid=verify(hostile_dual,hostile_cp,hostile_issuer,hostile_issuer_tip,hostile_minor,hostile_minor_tip).stdout
 assert "DUAL_REFERENCE_RECONCILED_HOLD" in locally_valid
 assert "independent_witnesses=0" in locally_valid and "recovery_authorized=false" in locally_valid
 attacker=consume(hostile_dual,hostile_cp,hostile_issuer,hostile_issuer_tip,hostile_minor,hostile_minor_tip,pk_x,sk_x,"9"*64,reg=hostile_signed).stdout
 assert "SIGNED_DUAL_CHALLENGE_CONSUMED_HOLD" in attacker
 assert "independent_witnesses=0" in attacker and "decision=HOLD" in attacker
 assert "DETACHED_CHALLENGE_HIGHWATER_MISMATCH_HOLD" in run(B329,"readback",hostile_signed,signed_second_tip,ok=False).stderr
 attacker_tip=signed_tip(hostile_signed,"attacker")
 assert "SIGNED_CHALLENGE_HISTORICAL_PREFIX_REWRITTEN_HOLD" in historic_verify(original_signed_cp,hostile_signed,attacker_tip,ok=False).stderr or "HISTORICAL_CHALLENGE_REPLAY_OR_SUBSTITUTION_HOLD" in historic_verify(original_signed_cp,hostile_signed,attacker_tip,ok=False).stderr
 hostile_signed_cp=historic_checkpoint(hostile_signed,attacker_tip,"hostile-new")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in historic_verify(hostile_signed_cp,hostile_signed,attacker_tip).stdout
 assert "independent_witnesses=0" in historic_verify(hostile_signed_cp,hostile_signed,attacker_tip).stdout

 assert "EXACT_SOURCE_OWNED" in run(B329,"readback",hostile_signed,attacker_tip).stdout

 damaged=root/"damaged.dual328"
 damaged.write_text(dual_2.read_text().replace("minority_prefix_sha256=","altered_minor_prefix=",1))
 assert "CHECKPOINT_FIELD_NAME_HOLD" in verify(damaged,cp_a,issuer,issuer_tip_c,minor,minor_tip_3,ok=False).stderr
 evidence={"schema":"sapphon-330-signed-challenge-prefix-v1","signed_receipt_historical_prefix_exact":True,"append_only_signed_challenge_extensions":True,"historical_signed_challenge_rollback_rejected":True,"coordinated_rewritten_receipt_chain_detected_against_original":True,"whole_local_challenge_world_replaced_passes_new_reference":True,,"real_ed25519_issuer_dual_reference_signatures":True,"duplicate_nonce_rejected":True,"stale_prior_highwater_rejected":True,"issuer_key_pin_substitution_rejected":True,"dual_checkpoint_pin_substitution_rejected":True,"invalid_signature_rejected":True,"retired_issuer_rejected":True,"replaced_both_histories_and_local_pins_consistent_but_hold":True,
   "native_315_dual_ed25519_issuer_rotations":True,
   "native_327_historical_issuer_prefix":True,
   "native_324_minor_history_audit":True,
   "both_histories_extended_legitimately":True,
   "issuer_old_tip_rejected":True,
   "minority_old_tip_rejected":True,
   "minority_rollback_detected":True,
   "historical_minor_rewrite_detected":True,
   "issuer_rewrite_detected_against_old_checkpoint":True,
   "full_local_source_and_checkpoint_rewrite_undetectable":True,
   "external_independent_custody_authenticated":False,
   "independent_witnesses":0,"quorum_authority":"NONE","admission":"DENY",
   "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>7:
  dest=pathlib.Path(sys.argv[7]);dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_330_SIGNED_CHALLENGE_HISTORICAL_PREFIX_HOLD")
