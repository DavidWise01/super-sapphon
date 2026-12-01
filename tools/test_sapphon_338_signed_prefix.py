#!/usr/bin/env python3
"""SAPPHON-332 native three-ledger structural triangulation, not independent custody.
SHA-256-valid synthetic SAPPHON329 receipts are NOT fresh Ed25519 proofs.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<12:raise SystemExit("usage b338 b337 b336 b335 b334 b333 b332 b330 b329 b315 b327 [evidence]")
B338,B337,B336,B335,B334,B333,B332,B330,B329,B315,B327=[pathlib.Path(s).resolve() for s in sys.argv[1:12]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((tuple(map(str,args)),p.returncode,p.stdout,p.stderr))
 return p
def ledger(nonces,variant="original"):
 prev="0"*64;out=b""
 for i,nonce in enumerate(nonces,1):
  fields=["SAPPHON329","1",str(i),nonce,sha(f"{variant}-cp-{i}".encode()),sha(f"{variant}-issuer-{i}".encode()),prev]
  body="|".join(fields);prev=sha(body.encode())
  out+=(body+"|"+prev+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon332-") as d:
 root=pathlib.Path(d);dirs={s:root/("archive-"+s) for s in "ABC"}
 for p in dirs.values():p.mkdir()
 nonces=["a"*64,"b"*64,"c"*64]
 def install(slot,values,variant="original"):
  (dirs[slot]/"signed-dual-challenges.log").write_bytes(ledger(values,variant))
 def bundle(slot,label,session="d"*64):
  reg=dirs[slot];tip=root/(label+".tip329");cp=root/(label+".cp330");reference=root/(label+".ref332")
  tip.write_text(run(B329,"capture",reg,"stdout").stdout)
  cp.write_text(run(B330,"capture",B329,reg,tip,session,"stdout").stdout)
  reference.write_text(run(B332,"reference",slot,cp,"stdout").stdout)
  return (cp,reference,reg,tip)
 def compare(a,b,c,ok=True):return run(B332,"triangulate",B330,B329,*a,*b,*c,ok=ok)
 for s in "ABC":install(s,nonces[:1])
 original={s:bundle(s,"original-"+s) for s in "ABC"}
 original_c=original["C"]
 freeze_c=root/"minority-C.freeze333"
 freeze_c.write_text(run(B333,"freeze",original_c[0],original_c[1],"d"*64,"stdout").stdout)
 def assess(a,b,c,freeze=freeze_c,frozen=original_c,ok=True):
  return run(B333,"assess",freeze,frozen[0],frozen[1],B332,B330,B329,*a,*b,*c,ok=ok)
 # SAPPHON-334 persistent challenge registry: caller-retained digest, no independent custodian.
 signed_registry=root/"replay334";signed_registry.mkdir()
 retained_freeze_digest=sha(freeze_c.read_bytes())
 def head334(reg=signed_registry):
  return run(B334,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def capture334(reg,label):
  anchor=root/(label+".anchor334")
  anchor.write_text(run(B334,"capture",reg,"stdout").stdout)
  return anchor
 def challenge334(a,b,c,nonce="1"*64,reg=signed_registry,expected=None,
                  pin=retained_freeze_digest,freeze=freeze_c,frozen=original_c,ok=True):
  h=head334(reg) if expected is None else expected
  return run(B334,"observe",reg,h,pin,nonce,B333,freeze,frozen[0],frozen[1],
             B332,B330,B329,*a,*b,*c,ok=ok)
 # Genuine Ed25519 challenger keys with source-owned SAPPHON-315 lineage.
 def issuer_key(label):
  sk=root/(label+".issuer.private.pem");pk=root/(label+".issuer.public.pem")
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pk)
  return sk,pk
 issuer_priv,issuer_pub=issuer_key("issuerA")
 successor_priv,successor_pub=issuer_key("issuerB")
 attacker_priv,attacker_pub=issuer_key("attacker")
 issuer_registry=root/"issuer-rotation315";issuer_registry.mkdir()
 run(B315,"enroll",issuer_registry,"issuer_alpha",issuer_pub)
 def issuer_head(reg=issuer_registry):
  return run(B315,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def issuer_anchor(reg,label):
  p=root/(label+".issuer315.anchor")
  p.write_text(run(B315,"capture",reg,"stdout").stdout)
  return p
 active_priv=issuer_priv;active_pub=issuer_pub;active_anchor=issuer_anchor(issuer_registry,"gen1")
 issuer_anchor_old=active_anchor
 def rotate_issuer(old_priv,old_pub,new_priv,new_pub):
  nonce="a"*64;expected=issuer_head()
  transition=root/"issuer-A-B.transition"
  transition.write_text(run(B315,"prepare",issuer_registry,old_pub,new_pub,nonce,"stdout").stdout)
  for private,suffix in ((old_priv,"old"),(new_priv,"new")):
   sig=root/("rotation-"+suffix+".sig")
   run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",transition,"-out",sig)
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",issuer_registry,old_pub,new_pub,
      transition,root/"rotation-old.sig",root/"rotation-new.sig",nonce,expected).stdout
  return issuer_anchor(issuer_registry,"gen2")
 def signed335(a,b,c,nonce="1"*64,reg=signed_registry,expected=None,
               public=None,private=None,signing_key=None,issuer_reg=issuer_registry,
               issuer_ref=None,expected_issuer=None,freeze=freeze_c,pin=retained_freeze_digest,
               frozen=original_c,ok=True):
  public=active_pub if public is None else public
  private=active_priv if private is None else private
  issuer_ref=active_anchor if issuer_ref is None else issuer_ref
  expected_head=head334(reg) if expected is None else expected
  generation_head=issuer_head(issuer_reg) if expected_issuer is None else expected_issuer
  inputs=[B335,"prepare",B315,issuer_reg,issuer_ref,public,freeze,expected_head,nonce,"stdout"]
  proposed=subprocess.run([str(x) for x in inputs],capture_output=True,text=True,timeout=30)
  if proposed.returncode:
   if ok:raise AssertionError(("unexpected issuer prepare rejection",proposed.stderr))
   return proposed
  seq=str(len(list(root.glob("envelope335-*.txt"))))
  envelope=root/("envelope335-"+seq+".txt")
  envelope.write_text(proposed.stdout)
  signature=root/("envelope335-"+seq+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private if signing_key is None else signing_key,
      "-in",envelope,"-out",signature)
  return run(B335,"accept",B315,issuer_reg,issuer_ref,public,generation_head,
             B334,reg,expected_head,freeze,pin,nonce,envelope,signature,
             B333,frozen[0],frozen[1],B332,B330,B329,*a,*b,*c,ok=ok)
 first_observation=signed335(original["A"],original["B"],original["C"]).stdout
 assert "SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD" in first_observation
 assert "issuer_generation=1" in first_observation
 # Freeze the original issuer-generation highwater and signed minority observation
 # before authorized issuer rotation and minority second-session challenge.
 issuer_checkpoint327=root/"original-issuer327.checkpoint"
 issuer_checkpoint327.write_text(run(B327,"capture",B315,issuer_registry,active_anchor,"d"*64,"stdout").stdout)
 def freeze336(issuer_cp,issuer_reg,issuer_tip,minor_reg,minor_tip,label):
  p=root/(label+".dual336.checkpoint")
  p.write_text(run(B336,"capture",B327,issuer_cp,B315,issuer_reg,issuer_tip,
      B334,minor_reg,minor_tip,"d"*64,"stdout").stdout)
  return p
 def verify336(cp,issuer_cp,issuer_reg,issuer_tip,minor_reg,minor_tip,ok=True,nonce="d"*64):
  return run(B336,"verify",cp,B327,issuer_cp,B315,issuer_reg,issuer_tip,
      B334,minor_reg,minor_tip,nonce,ok=ok)
 initial_issuer_tip=active_anchor
 first_minority_tip=capture334(signed_registry,"first336")
 original_checkpoint336=freeze336(issuer_checkpoint327,issuer_registry,
      initial_issuer_tip,signed_registry,first_minority_tip,"original")
 # Phase 337: sign the exact original dual checkpoint with the enrolled key.
 challenge_registry337=root/"issuer-signed337";challenge_registry337.mkdir()
 def head337(reg=challenge_registry337):
  return run(B337,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def signed_anchor337(reg,label):
  p=root/(label+".signed337.anchor")
  p.write_text(run(B337,"capture",reg,"stdout").stdout)
  return p
 def challenge337(cp,issuer_cp,issuer_reg,issuer_tip,minor_reg,minor_tip,
                  pub,private,nonce,reg=challenge_registry337,expected=None,
                  pinned_pub=None,pinned_cp=None,signer=None,ok=True):
  expected=head337(reg) if expected is None else expected
  pinned_pub=sha(pub.read_bytes()) if pinned_pub is None else pinned_pub
  pinned_cp=sha(cp.read_bytes()) if pinned_cp is None else pinned_cp
  label=str(len(list(root.glob("phase337-*.txt"))))
  msg=root/("phase337-"+label+".txt")
  msg.write_text(run(B337,"issue",pub,cp,expected,nonce,"stdout").stdout)
  sig=root/("phase337-"+label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",private if signer is None else signer,
      "-in",msg,"-out",sig)
  return run(B337,"consume",reg,expected,pub,pinned_pub,cp,pinned_cp,nonce,msg,sig,
      B336,issuer_cp,B327,B315,issuer_reg,issuer_tip,B334,minor_reg,minor_tip,ok=ok)
 first337=challenge337(original_checkpoint336,issuer_checkpoint327,issuer_registry,
      initial_issuer_tip,signed_registry,first_minority_tip,issuer_pub,issuer_priv,"4"*64).stdout
 assert "ISSUER_SIGNED_DUAL_HIGHWATER_CHALLENGE_CONSUMED_HOLD" in first337
 assert "independent_witnesses=0" in first337
 first_anchor337=signed_anchor337(challenge_registry337,"first")
 assert "EXACT_SOURCE_OWNED" in run(B337,"readback",challenge_registry337,first_anchor337).stdout
 def historical338(reg,tip,label,nonce="d"*64):
  p=root/(label+".cp338")
  p.write_text(run(B338,"capture",B337,reg,tip,nonce,"stdout").stdout)
  return p
 def check338(cp,reg,tip,nonce="d"*64,ok=True):
  return run(B338,"verify",cp,B337,reg,tip,nonce,ok=ok)
 original_cp338=historical338(challenge_registry337,first_anchor337,"original")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in check338(original_cp338,challenge_registry337,first_anchor337).stdout
 assert "SESSION_CHALLENGE_MISMATCH_HOLD" in check338(original_cp338,challenge_registry337,first_anchor337,"e"*64,ok=False).stderr

 assert "SIGNED_CHALLENGE_NONCE_REPLAY_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
     issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
     issuer_pub,issuer_priv,"4"*64,ok=False).stderr
 assert "ISSUER_ED25519_SIGNATURE_INVALID_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
     issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
     issuer_pub,issuer_priv,"6"*64,signer=attacker_priv,ok=False).stderr
 assert "ISSUER_KEY_PIN_REPLACED_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
     issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
     issuer_pub,issuer_priv,"6"*64,pinned_pub="f"*64,ok=False).stderr
 assert "ORIGINAL_DUAL_CP_PIN_REPLACED_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
     issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
     issuer_pub,issuer_priv,"6"*64,pinned_cp="f"*64,ok=False).stderr
 assert "EXPECTED_SIGNED_CHALLENGE_HEAD_STALE_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
     issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
     issuer_pub,issuer_priv,"6"*64,expected="0"*64,ok=False).stderr

 assert "DUAL_HISTORICAL_HIGHWATER_HOLD" in verify336(original_checkpoint336,issuer_checkpoint327,
      issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip).stdout
 assert "SESSION_CHALLENGE_CHANGED_HOLD" in verify336(original_checkpoint336,issuer_checkpoint327,
      issuer_registry,initial_issuer_tip,signed_registry,first_minority_tip,
      nonce="e"*64,ok=False).stderr

 assert "independent_witnesses=0" in first_observation
 assert "NATIVE334_CHALLENGE_REPLAY_OR_MINORITY_ANCESTRY_REJECTED_HOLD" in signed335(original["A"],original["B"],original["C"],ok=False).stderr
 assert "ISSUER_GENERATION_SIGNATURE_INVALID_HOLD" in signed335(original["A"],original["B"],original["C"],
     nonce="3"*64,signing_key=attacker_priv,ok=False).stderr
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed335(original["A"],original["B"],original["C"],
     nonce="3"*64,public=attacker_pub,private=attacker_priv,ok=False).stderr
 assert "FROZEN_SIGNED_MINORITY_PIN_REPLACED_HOLD" in signed335(original["A"],original["B"],original["C"],
     nonce="3"*64,pin="f"*64,ok=False).stderr
 assert "NATIVE334_CHALLENGE_REPLAY_OR_MINORITY_ANCESTRY_REJECTED_HOLD" in signed335(original["A"],original["B"],original["C"],
     nonce="3"*64,expected="f"*64,ok=False).stderr

 assert "SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD" in first_observation
 assert "rows=1" in run(B334,"audit",signed_registry).stdout and "independent_witnesses=0" in first_observation
 original_anchor334=capture334(signed_registry,"original-334")
 assert "EXACT_SOURCE_OWNED" in run(B334,"readback",signed_registry,original_anchor334).stdout
 assert "CHALLENGE_REPLAY_ACROSS_SESSIONS_HOLD" in challenge334(original["A"],original["B"],original["C"],ok=False).stderr
 assert "EXPECTED_HIGHWATER_STALE_HOLD" in challenge334(original["A"],original["B"],original["C"],nonce="2"*64,expected="0"*64,ok=False).stderr
 assert "OUTSIDE_PINNED_FREEZE_REPLACED_HOLD" in challenge334(original["A"],original["B"],original["C"],nonce="2"*64,pin="e"*64,ok=False).stderr

 first_assessment=assess(original["A"],original["B"],original["C"]).stdout
 assert "FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD" in first_assessment
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in first_assessment

 exact=compare(original["A"],original["B"],original["C"]).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in exact
 assert all(x+"=EQUAL" in exact for x in ["ab","ba","ac","ca","bc","cb"])
 assert "independently_authenticated_copies=0" in exact and "majority_is_quorum=false" in exact
 install("B",nonces[:2]);extb=bundle("B","extension-B")
 branch=compare(original["A"],extb,original["C"]).stdout
 assert "ab=ANCESTOR" in branch and "ba=DESCENDANT" in branch
 assert "ac=EQUAL" in branch and "ca=EQUAL" in branch
 assert "bc=DESCENDANT" in branch and "cb=ANCESTOR" in branch
 # A+B rewrite first historical row and extend; C retains original frozen record.
 for s in "AB":install(s,nonces[:2],"attacker-same")
 evil_a=bundle("A","evil-A");evil_b=bundle("B","evil-B")
 assert "NATIVE330_A_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(original["A"],evil_b,original["C"],ok=False).stderr
 majority=compare(evil_a,evil_b,original["C"]).stdout
 assert "FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD" in assess(evil_a,evil_b,original_c).stdout
 assert "TWO_MATCHING_AB_DIVERGENT_C_HOLD" in assess(evil_a,evil_b,original_c).stdout
 stale_issuer_head=issuer_head()
 active_anchor=rotate_issuer(issuer_priv,issuer_pub,successor_priv,successor_pub)
 active_pub=successor_pub;active_priv=successor_priv
 assert "rows=2" in run(B315,"audit",issuer_registry).stdout
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed335(evil_a,evil_b,original_c,
     nonce="3"*64,public=issuer_pub,private=issuer_priv,ok=False).stderr
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed335(evil_a,evil_b,original_c,
     nonce="3"*64,issuer_ref=issuer_anchor_old,ok=False).stderr
 assert "ISSUER_GENERATION_HEAD_STALE_HOLD" in signed335(evil_a,evil_b,original_c,
     nonce="3"*64,expected_issuer=stale_issuer_head,ok=False).stderr
 second_observation=signed335(evil_a,evil_b,original_c,nonce="2"*64).stdout
 assert "SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD" in second_observation
 assert "issuer_generation=2" in second_observation
 # Genuine generation 1→2 and minority row 1→2 extension preserve both prefixes.
 current_minority_tip=capture334(signed_registry,"second336")
 restored=verify336(original_checkpoint336,issuer_checkpoint327,
       issuer_registry,active_anchor,signed_registry,current_minority_tip).stdout
 assert "APPEND_ONLY_ISSUER_ROTATION_HOLD" in restored
 assert "APPEND_ONLY_MINORITY_OBSERVATIONS_HOLD" in restored
 second337=challenge337(original_checkpoint336,issuer_checkpoint327,issuer_registry,
       active_anchor,signed_registry,current_minority_tip,
       successor_pub,successor_priv,"5"*64).stdout
 assert "ISSUER_SIGNED_DUAL_HIGHWATER_CHALLENGE_CONSUMED_HOLD" in second337
 assert "rows=2" in run(B337,"audit",challenge_registry337).stdout
 second_anchor337=signed_anchor337(challenge_registry337,"second")
 assert "APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD" in check338(original_cp338,challenge_registry337,second_anchor337).stdout
 second_cp338=historical338(challenge_registry337,second_anchor337,"second")
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in check338(second_cp338,challenge_registry337,second_anchor337).stdout
 assert "NATIVE337_READBACK_REJECTED_HOLD" in check338(original_cp338,challenge_registry337,first_anchor337,ok=False).stderr
 signed_log=challenge_registry337/"dual-history-challenges-337.log"
 full_signed_log=signed_log.read_bytes()
 signed_log.write_bytes(b"".join(full_signed_log.splitlines(keepends=True)[:1]))
 rolled_tip337=signed_anchor337(challenge_registry337,"rolled")
 assert "SIGNED_CHALLENGE_ROLLBACK_HOLD" in check338(second_cp338,challenge_registry337,rolled_tip337,ok=False).stderr
 signed_log.write_bytes(full_signed_log)
 restored_tip337=signed_anchor337(challenge_registry337,"restored")
 assert "APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD" in check338(original_cp338,challenge_registry337,restored_tip337).stdout
 def rewrite_signed(blob):
  prior="0"*64;out=b""
  for index,line in enumerate(blob.decode().splitlines(),1):
   parts=line.split("|");parts[5]=sha(f"forged-issuer-{index}".encode());parts[6]=prior
   body="|".join(parts[:7]);prior=sha(body.encode())
   out+=(body+"|"+prior+"\n").encode()
  return out
 signed_log.write_bytes(rewrite_signed(full_signed_log))
 forged_current_tip=signed_anchor337(challenge_registry337,"rewritten-original-registry")
 assert "SIGNED_CHALLENGE_HISTORICAL_PREFIX_REWRITTEN_HOLD" in check338(second_cp338,challenge_registry337,forged_current_tip,ok=False).stderr
 signed_log.write_bytes(full_signed_log)

 assert "DETACHED_SIGNED_CHALLENGE_HIGHWATER_CHANGED_HOLD" in run(B337,
       "readback",challenge_registry337,first_anchor337,ok=False).stderr
 assert "SIGNED_CHALLENGE_NONCE_REPLAY_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
       issuer_registry,active_anchor,signed_registry,current_minority_tip,
       successor_pub,successor_priv,"5"*64,ok=False).stderr
 assert "ISSUER_RETIRED_OR_STALE_ANCHOR_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
       issuer_registry,active_anchor,signed_registry,current_minority_tip,
       issuer_pub,issuer_priv,"7"*64,ok=False).stderr
 assert "NATIVE336_FROZEN_DUAL_ANCESTRY_REJECTED_HOLD" in challenge337(original_checkpoint336,issuer_checkpoint327,
       issuer_registry,active_anchor,signed_registry,first_minority_tip,
       successor_pub,successor_priv,"7"*64,ok=False).stderr

 assert "NATIVE327_ORIGINAL_ISSUER_PREFIX_REJECTED_HOLD" in verify336(original_checkpoint336,
       issuer_checkpoint327,issuer_registry,issuer_anchor_old,signed_registry,current_minority_tip,ok=False).stderr
 assert "NATIVE334_DETACHED_HIGHWATER_CHANGED_HOLD" in verify336(original_checkpoint336,
       issuer_checkpoint327,issuer_registry,active_anchor,signed_registry,first_minority_tip,ok=False).stderr
 # Valid local rollback below a second retained highwater must fail.
 second_cp336=freeze336(issuer_checkpoint327,issuer_registry,active_anchor,
      signed_registry,current_minority_tip,"second")
 minor_log=signed_registry/"signed-minority-challenges-334.log"
 full_minor=minor_log.read_bytes()
 minor_log.write_bytes(b"".join(full_minor.splitlines(keepends=True)[:1]))
 rolled_minor_tip=capture334(signed_registry,"minor-rolled336")
 assert "MINORITY_OBSERVATION_ROLLBACK_HOLD" in verify336(
      second_cp336,issuer_checkpoint327,issuer_registry,active_anchor,
      signed_registry,rolled_minor_tip,ok=False).stderr
 minor_log.write_bytes(full_minor)
 restored_tip=capture334(signed_registry,"minor-restored336")
 assert "DUAL_HISTORICAL_HIGHWATER_HOLD" in verify336(
      original_checkpoint336,issuer_checkpoint327,issuer_registry,active_anchor,
      signed_registry,restored_tip).stdout
 # Source-controlled receipt hash re-signing creates local valid chain but changed original prefix.
 def rewritten_minority(blob):
  prior="0"*64;out=b""
  for index,line in enumerate(blob.decode().splitlines(),1):
   fields=line.split("|");fields[5]=sha(f"rewritten-assessment-{index}".encode())
   fields[6]=prior
   body="|".join(fields[:7]);prior=sha(body.encode())
   out+=(body+"|"+prior+"\n").encode()
  return out
 minor_log.write_bytes(rewritten_minority(full_minor))
 rewrite_tip=capture334(signed_registry,"rewritten-minor336")
 assert "MINORITY_ORIGINAL_HIGHWATER_REWRITTEN_HOLD" in verify336(
      original_checkpoint336,issuer_checkpoint327,issuer_registry,active_anchor,
      signed_registry,rewrite_tip,ok=False).stderr
 minor_log.write_bytes(full_minor)


 assert "SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD" in second_observation
 assert "rows=2" in run(B334,"audit",signed_registry).stdout
 second_anchor334=capture334(signed_registry,"second-334")
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B334,"readback",signed_registry,original_anchor334,ok=False).stderr
 assert "CHALLENGE_REPLAY_ACROSS_SESSIONS_HOLD" in challenge334(evil_a,evil_b,original_c,nonce="2"*64,ok=False).stderr
 assert "EXPECTED_HIGHWATER_STALE_HOLD" in challenge334(evil_a,evil_b,original_c,nonce="3"*64,expected="0"*64,ok=False).stderr

 assert "TWO_MATCHING_AB_DIVERGENT_C_HOLD" in majority
 assert "ab=EQUAL" in majority and "ba=EQUAL" in majority
 assert all(x+"=FORK" in majority for x in ["ac","ca","bc","cb"])
 assert "majority_is_quorum=false" in majority and "recovery_authorized=false" in majority
 # Source-owned reference slot can never silently be reassigned or edited.
 wrong=root/"wrong-slot.ref332"
 wrong.write_text(run(B332,"reference","B",evil_a[0],"stdout").stdout)
 assert "REFERENCE_A_SUBSTITUTED_HOLD" in compare((evil_a[0],wrong,evil_a[2],evil_a[3]),evil_b,original["C"],ok=False).stderr
 damaged=root/"damaged.ref332"
 damaged.write_text(evil_b[1].read_text().replace("rows=2","rows=9"))
 assert "REFERENCE_B_SUBSTITUTED_HOLD" in compare(evil_a,(evil_b[0],damaged,evil_b[2],evil_b[3]),original["C"],ok=False).stderr
 # Replacing current tip with original anchor fails independent native 329 readback.
 assert "NATIVE330_B_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,(evil_b[0],evil_b[1],evil_b[2],original["B"][3]),original["C"],ok=False).stderr
 # Coordinated controller also changes C: unchanged C checkpoint must refuse replacement.
 install("C",nonces[:2],"attacker-same")
 new_c=bundle("C","evil-C")
 assert "NATIVE333_MINORITY_ANCESTRY_REJECTED_HOLD" in challenge334(evil_a,evil_b,new_c,nonce="3"*64,ok=False).stderr
 assert "rows=2" in run(B334,"audit",signed_registry).stdout

 assert "FROZEN_SIGNED_MINORITY_C_ANCESTRY_REPLACED_HOLD" in assess(evil_a,evil_b,new_c,ok=False).stderr
 substituted_freeze=root/"substituted.freeze333"
 substituted_freeze.write_text(run(B333,"freeze",new_c[0],new_c[1],"d"*64,"stdout").stdout)
 assert "OUTSIDE_PINNED_FREEZE_REPLACED_HOLD" in challenge334(evil_a,evil_b,new_c,nonce="3"*64,freeze=substituted_freeze,ok=False).stderr
 replaced_registry=root/"rewritten-334";replaced_registry.mkdir()
 overwritten=challenge334(evil_a,evil_b,new_c,nonce="f"*64,reg=replaced_registry,
                          pin=sha(substituted_freeze.read_bytes()),freeze=substituted_freeze,
                          frozen=new_c).stdout
 assert "FROZEN_SIGNED_MINORITY_CHALLENGE_RETAINED_HOLD" in overwritten
 assert "independent_witnesses=0" in overwritten and "recovery_authorized=false" in overwritten
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B334,"readback",replaced_registry,second_anchor334,ok=False).stderr
 new_anchor=capture334(replaced_registry,"rewritten-new-anchor")
 assert "EXACT_SOURCE_OWNED" in run(B334,"readback",replaced_registry,new_anchor).stdout
 # Replacing issuer enrollment and locally retained trust pins also creates
 # a consistent new world. It is not independent custody or recovery.
 forged_issuer_registry=root/"forged-issuer315";forged_issuer_registry.mkdir()
 run(B315,"enroll",forged_issuer_registry,"issuer_alpha",attacker_pub)
 forged_issuer_anchor=issuer_anchor(forged_issuer_registry,"forged-issuer")
 # Source-controlled issuer registry substitution fails the unchanged 327 checkpoint.
 forged_minor_current=capture334(replaced_registry,"rewritten-minor336")
 assert "NATIVE327_ORIGINAL_ISSUER_PREFIX_REJECTED_HOLD" in verify336(
     original_checkpoint336,issuer_checkpoint327,forged_issuer_registry,forged_issuer_anchor,
     replaced_registry,forged_minor_current,ok=False).stderr
 attacker_cp327=root/"attacker-issuer327.checkpoint"
 attacker_cp327.write_text(run(B327,"capture",B315,forged_issuer_registry,forged_issuer_anchor,
     "d"*64,"stdout").stdout)
 assert "ORIGINAL_ISSUER_CHECKPOINT_REPLACED_HOLD" in verify336(
     original_checkpoint336,attacker_cp327,forged_issuer_registry,forged_issuer_anchor,
     replaced_registry,forged_minor_current,ok=False).stderr
 # Both original pins changed: passes source-owned structural consistency, still HOLD.
 newly_pinned=freeze336(attacker_cp327,forged_issuer_registry,forged_issuer_anchor,
       replaced_registry,forged_minor_current,"attacker")
 forged_dual=verify336(newly_pinned,attacker_cp327,forged_issuer_registry,forged_issuer_anchor,
       replaced_registry,forged_minor_current).stdout
 assert "DUAL_HISTORICAL_HIGHWATER_HOLD" in forged_dual
 assert "independently_authenticated_references=0" in forged_dual
 # The attacker cannot pass its rewrites under the original SAPPHON-336 freeze.
 assert "NATIVE336_FROZEN_DUAL_ANCESTRY_REJECTED_HOLD" in challenge337(
       original_checkpoint336,issuer_checkpoint327,forged_issuer_registry,
       forged_issuer_anchor,replaced_registry,forged_minor_current,
       attacker_pub,attacker_priv,"8"*64,ok=False).stderr
 # With both historical pins and signed-ledger source replaced, local consistency returns.
 forged_signed_registry=root/"forged-signed337";forged_signed_registry.mkdir()
 forged_signed=challenge337(newly_pinned,attacker_cp327,forged_issuer_registry,
       forged_issuer_anchor,replaced_registry,forged_minor_current,
       attacker_pub,attacker_priv,"9"*64,reg=forged_signed_registry).stdout
 assert "ISSUER_SIGNED_DUAL_HIGHWATER_CHALLENGE_CONSUMED_HOLD" in forged_signed
 assert "independent_witnesses=0" in forged_signed and "recovery_authorized=false" in forged_signed
 assert "DETACHED_SIGNED_CHALLENGE_HIGHWATER_CHANGED_HOLD" in run(B337,
       "readback",forged_signed_registry,second_anchor337,ok=False).stderr
 forged_anchor=signed_anchor337(forged_signed_registry,"forged")
 assert "SIGNED_CHALLENGE_HISTORICAL_PREFIX_REWRITTEN_HOLD" in check338(original_cp338,forged_signed_registry,forged_anchor,ok=False).stderr or "HISTORICAL_CHALLENGE_REPLAY_OR_SUBSTITUTION_HOLD" in check338(original_cp338,forged_signed_registry,forged_anchor,ok=False).stderr
 adversarial_cp338=historical338(forged_signed_registry,forged_anchor,"attacker")
 forged_status=check338(adversarial_cp338,forged_signed_registry,forged_anchor).stdout
 assert "EXACT_SIGNED_CHALLENGE_HISTORY_HOLD" in forged_status
 assert "independent_witnesses=0" in forged_status and "recovery_authorized=false" in forged_status

 assert "EXACT_SOURCE_OWNED" in run(B337,"readback",forged_signed_registry,forged_anchor).stdout

 assert "recovery_authorized=false" in forged_dual

 signed_attacker=signed335(evil_a,evil_b,new_c,nonce="e"*64,reg=replaced_registry,
       public=attacker_pub,private=attacker_priv,
       issuer_reg=forged_issuer_registry,issuer_ref=forged_issuer_anchor,
       freeze=substituted_freeze,pin=sha(substituted_freeze.read_bytes()),frozen=new_c).stdout
 assert "SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD" in signed_attacker
 assert "lineage_authentication=SOURCE_OWNED_ONLY" in signed_attacker
 assert "independent_witnesses=0" in signed_attacker and "recovery_authorized=false" in signed_attacker
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B334,"readback",replaced_registry,second_anchor334,ok=False).stderr


 assert "FROZEN_SIGNED_MINORITY_C_REFERENCE_REPLACED_HOLD" in assess(evil_a,evil_b,new_c,frozen=new_c,ok=False).stderr
 replacement=assess(evil_a,evil_b,new_c,freeze=substituted_freeze,frozen=new_c).stdout
 assert "FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD" in replacement
 assert "independent_witnesses=0" in replacement and "recovery_authorized=false" in replacement

 assert "NATIVE330_C_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,evil_b,original["C"],ok=False).stderr
 forged=compare(evil_a,evil_b,new_c).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in forged
 assert "independently_authenticated_copies=0" in forged
 assert "winner=NONE" in forged and "decision=HOLD" in forged
 # A different B rewrite forks all other pairs while two matching AC remain a local-only pair.
 install("B",nonces[:2],"attacker-different")
 divergent_b=bundle("B","divergent-B")
 diverged=compare(evil_a,divergent_b,new_c).stdout
 assert "TWO_MATCHING_AC_DIVERGENT_B_HOLD" in diverged
 # Malformed row is rejected by native 329 before triangulation.
 (dirs["B"]/"signed-dual-challenges.log").write_bytes(b"forged\n")
 assert "NATIVE330_B_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,divergent_b,new_c,ok=False).stderr
 evidence={"schema":"sapphon-338-frozen-signed-dual-challenge-prefix-v1","original_signed_dual_history_checkpoint":True,"legitimate_signed_dual_extension":True,"two_row_frozen_highwater_rollback_rejected":True,"synthetic_signed_ledger_rewrite_rejected_against_original":True,"fully_replaced_source_and_anchor_still_locally_consistent":True,"real_ed25519_dual_highwater_signatures":True,"new_challenge_after_issuer_rotation":True,"cross_session_signed_highwater":True,"signed_nonce_replay_rejected":True,"invalid_signature_rejected":True,"retired_signer_rejected":True,"old_current_minor_tip_rejected":True,"full_local_repinning_still_non_authoritative":True,"frozen_original_issuer_generation":True,"frozen_original_minority_highwater":True,"genuine_ed25519_rotation_issuer_a_to_b":True,"original_issuer_prefix_extended":True,"original_minority_prefix_extended":True,"minority_source_rehash_detected":True,"original_issuer_registry_substitution_detected":True,"full_caller_pins_replacement_locally_consistent":True,"real_issuer_ed25519_generation_signatures":True,"real_dual_signed_key_rotation":True,"retired_issuer_rejected":True,"invalid_signature_rejected":True,"stale_issuer_anchor_and_head_rejected":True,"frozen_minority_hash_pin_replacement_rejected":True,"issuer_independence_authenticated":False,"two_consumed_challenges":True,"replay_rejected":True,"stale_expected_head_rejected":True,"fixed_original_freeze_digest_required":True,"native_333_preserved_minority_ab_rewrite":True,"original_c_rewrite_rejected":True,"detached_highwater_rollback_rejected":True,"source_owned_total_repinning_still_possible":True,"original_frozen_c_survives_ab_rewrite":True,"frozen_c_replacement_rejected":True,"new_c_reference_substitution_rejected_against_original_freeze":True,"full_local_reference_replacement_still_non_authoritative":True,
  "native_329_330_source_owned_ancestry":True,"six_directional_relationships":True,
  "matching_three_copies_no_quorum":True,"legitimate_ancestor_extension":True,
  "coordinated_ab_majority_rewrite_vs_frozen_c_detected":True,
  "retained_reference_blocks_original_a_rewrite":True,
  "wrong_slot_rejected":True,"tampered_reference_rejected":True,
  "stale_tip_rejected":True,"historical_c_replacement_blocked":True,
  "all_three_histories_and_local_references_replaced_can_match":True,
  "malformed_ledger_rejected":True,
  "fresh_historical_ed25519_signatures_tested":False,
  "independent_witnesses":0,"quorum_authority":"NONE",
  "admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>12:
  p=pathlib.Path(sys.argv[12]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_338_SIGNED_DUAL_HISTORICAL_PREFIX_HOLD")
