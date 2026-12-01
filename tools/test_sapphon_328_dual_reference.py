#!/usr/bin/env python3
"""SAPPHON-328 source-owned dual-prefix qualification with real Ed25519 issuer rotations.
Minority challenge rows are synthetic, SHA-256-valid structural fixtures, not new signatures.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b328 b327 b315 b324 [evidence]")
B328,B327,B315,B324=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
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
 first=verify(dual_1,cp_a,issuer,issuer_tip_a,minor,minor_tip_1).stdout
 assert "DUAL_REFERENCE_RECONCILED_HOLD" in first and "EXACT_ISSUER_HISTORY_HOLD" in first
 assert "EXACT_MINORITY_PREFIX_HOLD" in first and "independent_witnesses=0" in first
 issuer_tip_b=rotate(issuer,sk_a,pk_a,sk_b,pk_b,"a"*64,"issuer-b")
 install_minor(minor,["1"*64,"2"*64]);minor_tip_2=anchor(B324,minor,"minority-two")
 extended=verify(dual_1,cp_a,issuer,issuer_tip_b,minor,minor_tip_2).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in extended and "APPEND_ONLY_MINORITY_EXTENSION_HOLD" in extended
 dual_2=freeze(cp_a,issuer,issuer_tip_b,minor,minor_tip_2,"second")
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
 locally_valid=verify(hostile_dual,hostile_cp,hostile_issuer,hostile_issuer_tip,hostile_minor,hostile_minor_tip).stdout
 assert "DUAL_REFERENCE_RECONCILED_HOLD" in locally_valid
 assert "independent_witnesses=0" in locally_valid and "recovery_authorized=false" in locally_valid
 damaged=root/"damaged.dual328"
 damaged.write_text(dual_2.read_text().replace("minority_prefix_sha256=","altered_minor_prefix=",1))
 assert "CHECKPOINT_FIELD_NAME_HOLD" in verify(damaged,cp_a,issuer,issuer_tip_c,minor,minor_tip_3,ok=False).stderr
 evidence={"schema":"sapphon-328-dual-issuer-minority-frozen-prefix-v1",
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
 if len(sys.argv)>5:
  dest=pathlib.Path(sys.argv[5]);dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_328_DUAL_REFERENCE_PREFIX_HOLD")
