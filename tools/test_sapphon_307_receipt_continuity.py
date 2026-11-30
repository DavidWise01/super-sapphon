#!/usr/bin/env python3
"""SAPPHON-307: persistent real signed receipt exchange, replay across restarts and detached highwater.
Synthetic controller identity only; no independent custody or admission.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage test b307 b306 b305 b304 [evidence]")
B307,B306,B305,B304=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon307-") as tmp:
 root=pathlib.Path(tmp)
 reg=root/"issuance";reg.mkdir()
 pin=root/"pin";pin.write_text("SOURCE_OWNED|zero_independent_witnesses\n")
 nonce="d"*64;lineage="c"*64
 def issue(directory,who,challenge):
  return run(B304,"issue",directory,pin,who,challenge)
 def tip(directory,label):
  out=root/(label+".anchor")
  out.write_text(run(B304,"capture",directory,"stdout").stdout)
  return out
 def cp(directory,anchor,label):
  out=root/(label+".checkpoint")
  out.write_text(run(B305,"capture",B304,directory,anchor,lineage,"stdout").stdout)
  return out
 def keypair(label):
  sk=root/(label+".priv");pk=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pk)
  return sk,pk
 def signed(label,checkpoint,secret,public,controller):
  receipt=root/(label+".receipt");sig=root/(label+".sig")
  receipt.write_text(run(B306,"receipt",checkpoint,public,controller,nonce,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",secret,"-in",receipt,"-out",sig)
  return (checkpoint,receipt,sig,public)
 def append(archive,record_a,record_b,registry=reg,anchor=None,ok=True):
  if anchor is None:anchor=latest
  return run(B307,"append",archive,B306,B305,B304,registry,anchor,*record_a,*record_b,nonce,ok=ok)
 def snap(directory):
  return (directory/"custody-pairs.log").read_bytes()
 issue(reg,"controllerA","a"*64)
 latest=tip(reg,"initial")
 checkpoint=cp(reg,latest,"initial")
 secret_a,pub_a=keypair("A");secret_b,pub_b=keypair("B")
 record_a=signed("A",checkpoint,secret_a,pub_a,"controllerA")
 record_b=signed("B",checkpoint,secret_b,pub_b,"controllerB")
 archive=root/"custody-history";archive.mkdir()
 first=append(archive,record_a,record_b).stdout
 assert "SIGNED_PAIR_RETAINED_SOURCE_OWNED_HOLD" in first,first
 original=snap(archive)
 observed=root/"initial-highwater"
 observed.write_text(run(B307,"capture",archive,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B307,"readback",archive,observed).stdout
 assert "EXACT_SIGNED_PAIR_REPLAY_HOLD" in append(archive,record_a,record_b,ok=False).stderr
 assert snap(archive)==original
 # A different pair with identical challenge but valid signatures must be retained, not admitted.
 record_c=signed("C",checkpoint,secret_b,pub_b,"controllerC")
 alternate=append(archive,record_a,record_c).stdout
 assert "CONTRADICTORY_CHALLENGE_PAIR_RETAINED_HOLD" in alternate,alternate
 aud=run(B307,"audit",archive).stdout
 assert "rows=2" in aud and "repeated_challenge_observations=1" in aud
 head=aud.split("head=")[1].split("|")[0]
 assert "VALID_SOURCE_OWNED" in run(B307,"audit",archive,head).stdout
 current=root/"current-highwater";current.write_text(run(B307,"capture",archive,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B307,"readback",archive,current).stdout
 assert "EXACT_SIGNED_PAIR_REPLAY_HOLD" in append(archive,record_a,record_c,ok=False).stderr
 badsig=list(record_c)
 forged=root/"invalid-signature";forged.write_bytes(b"0"*64)
 badsig[2]=forged
 assert "NATIVE306_PAIR_REJECTED_HOLD" in append(archive,record_a,badsig,ok=False).stderr
 wrongkey=list(record_c);wrongkey[3]=pub_a
 assert "NATIVE306_PAIR_REJECTED_HOLD" in append(archive,record_a,wrongkey,ok=False).stderr
 assert "NATIVE306_PAIR_REJECTED_HOLD" in append(archive,record_a,record_b,anchor=root/"nonexistent",ok=False).stderr
 # A valid old prefix can be rolled back locally but conflicts with the separately retained tip.
 (archive/"custody-pairs.log").write_bytes(original)
 assert "EXACT_SOURCE_OWNED" in run(B307,"readback",archive,observed).stdout
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B307,"readback",archive,current,ok=False).stderr
 assert "EXPECTED_HIGHWATER_MISMATCH_HOLD" in run(B307,"audit",archive,head,ok=False).stderr
 # Coordinated controller replacement of signing identities, registry and detached anchor.
 forged_registry=root/"forged-issuance";forged_registry.mkdir()
 issue(forged_registry,"controllerX","f"*64)
 forged_tip=tip(forged_registry,"forged-tip")
 forged_cp=cp(forged_registry,forged_tip,"forged")
 sk_c,pk_c=keypair("C");sk_d,pk_d=keypair("D")
 fa=signed("forged-A",forged_cp,sk_c,pk_c,"controllerA")
 fb=signed("forged-B",forged_cp,sk_d,pk_d,"controllerB")
 replaced=root/"forged-receipt-history";replaced.mkdir()
 assert "SIGNED_PAIR_RETAINED_SOURCE_OWNED_HOLD" in append(replaced,fa,fb,registry=forged_registry,anchor=forged_tip).stdout
 rewritten=(replaced/"custody-pairs.log").read_bytes()
 (archive/"custody-pairs.log").write_bytes(rewritten)
 forged_anchor=root/"forged-highwater";forged_anchor.write_text(run(B307,"capture",archive,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B307,"readback",archive,forged_anchor).stdout
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B307,"readback",archive,observed,ok=False).stderr
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B307,"readback",archive,current,ok=False).stderr
 assert "independent_witnesses=0" in run(B307,"audit",archive).stdout
 evidence={"schema":"sapphon-307-persistent-signed-pairs-v1",
 "real_ed25519_receipts":True,"native_306_revalidation":True,
 "restart_exact_replay_rejected":True,"same_challenge_different_pair_retained":True,
 "signature_forgery_rejected":True,"public_key_substitution_rejected":True,
 "missing_issuance_anchor_rejected":True,"sha256_chain_and_highwater_qualified":True,
 "rollback_detected_against_separately_retained_tip":True,
 "source_controller_can_resign_and_replace_local_anchors":True,
 "independent_external_identity_verified":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  path=pathlib.Path(sys.argv[5]);path.parent.mkdir(parents=True,exist_ok=True)
  path.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_307_PERSISTENT_SIGNED_RECEIPT_HIGHWATER_HOLD")
