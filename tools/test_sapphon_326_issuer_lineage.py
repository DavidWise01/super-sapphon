#!/usr/bin/env python3
"""SAPPHON-322: three source-owned receipt archives, six directional ancestry classifications.
Synthetic SHA-256-valid rows do not independently authenticate historical Ed25519 custodians.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<9:raise SystemExit("usage test.py b326 b325 b324 b323 b322 b320 b319 b315 [evidence]")
B326,B325,B324,B323,B322,B320,B319,B315=[pathlib.Path(s).resolve() for s in sys.argv[1:9]]
def sha(v):return hashlib.sha256(v).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(challenges,variant="original"):
 prev="0"*64;out=b""
 for i,nonce in enumerate(challenges,1):
  bits=["SAPPHON319","1",str(i),nonce]
  bits.extend(sha(f"{variant}-{i}-{k}".encode()) for k in range(7))
  bits.append(prev);body="|".join(bits)
  prev=sha(body.encode());out+=(body+"|"+prev+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon322-") as t:
 root=pathlib.Path(t)
 dirs={v:root/("archive-"+v) for v in "ABC"}
 for d in dirs.values():d.mkdir()
 challenges=["a"*64,"b"*64,"c"*64]
 session="d"*64
 def install(slot,values,variant="original"):
  (dirs[slot]/"custody-receipt-pairs.log").write_bytes(ledger(values,variant))
 def make(slot,label):
  d=dirs[slot]
  tip=root/(label+".tip")
  tip.write_text(run(B319,"capture",d,"stdout").stdout)
  cp=root/(label+".cp")
  cp.write_text(run(B320,"capture",B319,d,tip,session,"stdout").stdout)
  reference=root/(label+".ref")
  reference.write_text(run(B322,"reference",slot,cp,"stdout").stdout)
  return (cp,reference,d,tip)
 def compare(a,b,c,ok=True):
  return run(B322,"triangulate",B320,B319,*a,*b,*c,ok=ok)
 for slot in "ABC":install(slot,challenges[:1])
 original={k:make(k,"original-"+k) for k in "ABC"}
 original_c=original["C"]
 freeze_c=root/"minority-C.freeze"
 freeze_c.write_text(run(B323,"freeze",original_c[0],original_c[1],session,"stdout").stdout)
 def assess(a,b,c,f=freeze_c,minor=original_c,ok=True):
  return run(B323,"assess",f,minor[0],minor[1],B322,B320,B319,*a,*b,*c,ok=ok)
 assert "FROZEN_MINORITY_C_SURVIVES_HOLD" in assess(original["A"],original["B"],original["C"]).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in assess(original["A"],original["B"],original["C"]).stdout
 # Independent custody is NOT asserted: the retained pin is a caller-provided fingerprint.
 minority_ledger=root/"minority-challenge-registry";minority_ledger.mkdir()
 freeze_pin=sha(freeze_c.read_bytes())
 def head324(reg):
  return run(B324,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def capture324(reg,label):
  file=root/(label+".highwater")
  file.write_text(run(B324,"capture",reg,"stdout").stdout)
  return file
 def observe(a,b,c,nonce="1"*64,reg=minority_ledger,pin=freeze_pin,fr=freeze_c,mincp=original_c[0],minref=original_c[1],expected=None,ok=True):
  previous=head324(reg) if expected is None else expected
  return run(B324,"observe",reg,previous,pin,nonce,B323,fr,mincp,minref,B322,B320,B319,*a,*b,*c,ok=ok)
 # Real issuer Ed25519 signatures are separate from synthetic receipt archive rows.
 issuer_priv=root/"issuer-private.pem";issuer_pub=root/"issuer-public.pem"
 successor_priv=root/"successor-private.pem";successor_pub=root/"successor-public.pem"
 attacker_priv=root/"attacker-private.pem";attacker_pub=root/"attacker-public.pem"
 for sk,pk in ((issuer_priv,issuer_pub),(successor_priv,successor_pub),(attacker_priv,attacker_pub)):
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pk)
 issuer_pin=sha(issuer_pub.read_bytes())
 issuer_registry=root/"issuer-generations";issuer_registry.mkdir()
 run(B315,"enroll",issuer_registry,"issuer_alpha",issuer_pub)
 def issuer_head(reg=issuer_registry):
  return run(B315,"audit",reg).stdout.split("head=")[1].split("|")[0]
 def issuer_anchor(reg,label):
  out=root/(label+".issuer-anchor")
  out.write_text(run(B315,"capture",reg,"stdout").stdout)
  return out
 enrolled_anchor=issuer_anchor(issuer_registry,"enrolled")
 active_pub=issuer_pub
 active_priv=issuer_priv
 active_anchor=enrolled_anchor
 def rotate_issuer(old_private,old_public,new_private,new_public,label):
  h=issuer_head();nonce="a"*64
  transition=root/(label+".transition")
  transition.write_text(run(B315,"prepare",issuer_registry,old_public,new_public,nonce,"stdout").stdout)
  oldsig=root/(label+"-old.sig");newsig=root/(label+"-new.sig")
  for private,signature in ((old_private,oldsig),(new_private,newsig)):
   run("openssl","pkeyutl","-sign","-rawin","-inkey",private,"-in",transition,"-out",signature)
  assert "DUAL_SIGNED_ROTATION_HOLD" in run(B315,"rotate",issuer_registry,old_public,new_public,transition,oldsig,newsig,nonce,h).stdout
  return issuer_anchor(issuer_registry,label+"-new")
 def signed_observe(a,b,c,nonce="1"*64,reg=minority_ledger,expected=None,public=None,key=None,pinned_key=None,
                    frozen=freeze_c,pinned_freeze=freeze_pin,mincp=original_c[0],minref=original_c[1],
                    issuer_reg=issuer_registry,issuer_ref=None,expected_issuer=None,ok=True):
  public=public if public is not None else active_pub
  key=key if key is not None else active_priv
  issuer_ref=issuer_ref if issuer_ref is not None else active_anchor
  h=head324(reg) if expected is None else expected
  ih=issuer_head(issuer_reg) if expected_issuer is None else expected_issuer
  suffix=str(len(list(root.glob("issued-*.challenge"))))
  msg=root/("issued-"+nonce[:2]+"-"+suffix+".challenge")
  msg.write_text(run(B325,"issue",public,frozen,h,nonce,"stdout").stdout)
  sig=root/(msg.stem+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",msg,"-out",sig)
  envelope=root/(msg.stem+".generation")
  # prepare fails closed for retired issuers/stale registry anchors.
  proposed=subprocess.run([str(x) for x in (B326,"prepare",B315,issuer_reg,issuer_ref,public,frozen,h,nonce,"stdout")],text=True,capture_output=True,timeout=30)
  if proposed.returncode!=0:
   if ok:raise AssertionError(("prepare rejected unexpected",proposed.stderr))
   return proposed
  envelope.write_text(proposed.stdout)
  generation_sig=root/(msg.stem+".generation.sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",envelope,"-out",generation_sig)
  return run(B326,"accept",B315,issuer_reg,issuer_ref,public,ih,B325,B324,reg,h,
             frozen,pinned_freeze,nonce,envelope,generation_sig,msg,sig,
             B323,mincp,minref,B322,B320,B319,*a,*b,*c,ok=ok)
 initial_observation=signed_observe(original["A"],original["B"],original["C"]).stdout
 assert "GENERATION_PINNED_ISSUER_CHALLENGE_CONSUMED" in initial_observation
 assert "lineage_authentication=SOURCE_OWNED_ONLY" in initial_observation
 # A second native challenge with the same nonce cannot bypass SAPPHON324's persistent replay.
 assert "NATIVE325_SIGNED_CHALLENGE_OR_REPLAY_REJECTED_HOLD" in signed_observe(original["A"],original["B"],original["C"],ok=False).stderr
 # Signature from non-enrolled key over a document naming the pinned issuer must fail.
 assert "ISSUER_GENERATION_SIGNATURE_INVALID_HOLD" in signed_observe(original["A"],original["B"],original["C"],nonce="3"*64,key=attacker_priv,ok=False).stderr
 # Caller retaining the old issuer fingerprint detects public key substitution.
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed_observe(original["A"],original["B"],original["C"],nonce="3"*64,public=attacker_pub,key=attacker_priv,ok=False).stderr
 # Caller retaining the frozen minority fingerprint detects reference substitution.
 assert "NATIVE325_SIGNED_CHALLENGE_OR_REPLAY_REJECTED_HOLD" in signed_observe(original["A"],original["B"],original["C"],nonce="3"*64,pinned_freeze="f"*64,ok=False).stderr
 assert "NATIVE325_SIGNED_CHALLENGE_OR_REPLAY_REJECTED_HOLD" in signed_observe(original["A"],original["B"],original["C"],nonce="3"*64,expected="0"*64,ok=False).stderr

 assert "GENERATION_PINNED_ISSUER_CHALLENGE_CONSUMED" in initial_observation
 assert "independent_witnesses=0" in initial_observation
 tip324_1=capture324(minority_ledger,"minority-first")
 assert "EXACT_SOURCE_OWNED" in run(B324,"readback",minority_ledger,tip324_1).stdout
 assert "CHALLENGE_REPLAY_ACROSS_SESSIONS_HOLD" in observe(original["A"],original["B"],original["C"],ok=False).stderr
 assert "EXPECTED_HIGHWATER_STALE_HOLD" in observe(original["A"],original["B"],original["C"],expected="0"*64,ok=False).stderr
 assert "OUTSIDE_PINNED_FREEZE_REPLACED_HOLD" in observe(original["A"],original["B"],original["C"],nonce="2"*64,pin="f"*64,ok=False).stderr

 exact=compare(original["A"],original["B"],original["C"]).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in exact
 assert all(x+"=EQUAL" in exact for x in ("ab","ba","ac","ca","bc","cb"))
 assert "independent_witnesses=0" in exact and "majority_is_quorum=false" in exact
 # True descendants produce six directional ancestor/descendant relationships.
 install("B",challenges[:2]);desc_b=make("B","descendant-B")
 out=compare(original["A"],desc_b,original["C"]).stdout
 assert "ab=ANCESTOR" in out and "ba=DESCENDANT" in out
 assert "ac=EQUAL" in out and "ca=EQUAL" in out
 assert "bc=DESCENDANT" in out and "cb=ANCESTOR" in out
 # A and B rewritten by one controller, while the original C remains frozen.
 install("A",challenges[:2],"attacker-A-B")
 install("B",challenges[:2],"attacker-A-B")
 rewritten_a=make("A","attacker-A");rewritten_b=make("B","attacker-B")
 assert "A_NATIVE320_ANCESTRY_REJECTED_HOLD" in compare(original["A"],rewritten_b,original["C"],ok=False).stderr
 majority=compare(rewritten_a,rewritten_b,original["C"]).stdout
 still=assess(rewritten_a,rewritten_b,original_c).stdout
 assert "FROZEN_MINORITY_C_SURVIVES_HOLD" in still
 assert "TWO_MATCHING_AB_ONE_DIVERGENT_C_HOLD" in still
 assert "independent_witnesses=0" in still
 # Move issuer generation 1→2 with two authentic Ed25519 transition signatures.
 stale_issuer_head=issuer_head()
 active_anchor=rotate_issuer(issuer_priv,issuer_pub,successor_priv,successor_pub,"issuer-A-B")
 active_pub=successor_pub
 active_priv=successor_priv
 assert "rows=2" in run(B315,"audit",issuer_registry).stdout
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed_observe(rewritten_a,rewritten_b,original_c,nonce="3"*64,public=issuer_pub,key=issuer_priv,ok=False).stderr
 assert "RETIRED_OR_STALE_ISSUER_HOLD" in signed_observe(rewritten_a,rewritten_b,original_c,nonce="3"*64,issuer_ref=enrolled_anchor,ok=False).stderr
 assert "ISSUER_GENERATION_HEAD_STALE_HOLD" in signed_observe(rewritten_a,rewritten_b,original_c,nonce="3"*64,expected_issuer=stale_issuer_head,ok=False).stderr
 # Second session: A/B now rewritten, original C remains protected by the same frozen reference.
 second=signed_observe(rewritten_a,rewritten_b,original_c,nonce="2"*64).stdout
 assert "GENERATION_PINNED_ISSUER_CHALLENGE_CONSUMED" in second
 assert "GENERATION_PINNED_ISSUER_CHALLENGE_CONSUMED" in second
 assert "rows=2" in run(B324,"audit",minority_ledger).stdout
 tip324_2=capture324(minority_ledger,"minority-second")
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B324,"readback",minority_ledger,tip324_1,ok=False).stderr
 assert "CHALLENGE_REPLAY_ACROSS_SESSIONS_HOLD" in observe(rewritten_a,rewritten_b,original_c,nonce="2"*64,ok=False).stderr

 assert "TWO_MATCHING_AB_ONE_DIVERGENT_C_HOLD" in majority
 assert "ab=EQUAL" in majority and "ba=EQUAL" in majority
 assert "ac=FORK" in majority and "ca=FORK" in majority
 assert "bc=FORK" in majority and "cb=FORK" in majority
 assert "independently_authenticated_copies=0" in majority
 assert "majority_is_quorum=false" in majority and "recovery_authorized=false" in majority
 # A mismatched self-hashed claimed reference is rejected before counting copies.
 wrong_slot=root/"wrong-slot.ref"
 wrong_slot.write_text(run(B322,"reference","B",rewritten_a[0],"stdout").stdout)
 assert "PIN_A_REPLACED_OR_WRONG_SLOT_HOLD" in compare((rewritten_a[0],wrong_slot,rewritten_a[2],rewritten_a[3]),rewritten_b,original["C"],ok=False).stderr
 forged_ref=root/"tampered.ref";forged_ref.write_text(rewritten_b[1].read_text().replace("rows=","false_rows=",1))
 assert "PIN_B_REPLACED_OR_WRONG_SLOT_HOLD" in compare(rewritten_a,(rewritten_b[0],forged_ref,rewritten_b[2],rewritten_b[3]),original["C"],ok=False).stderr
 assert "B_NATIVE320_ANCESTRY_REJECTED_HOLD" in compare(rewritten_a,(rewritten_b[0],rewritten_b[1],rewritten_b[2],original["B"][3]),original["C"],ok=False).stderr
 # C is rewritten too: unchanged original minority cannot validate.
 install("C",challenges[:2],"attacker-A-B")
 rewritten_c=make("C","attacker-C")
 assert "NATIVE323_MINORITY_ANCESTRY_REJECTED_HOLD" in observe(rewritten_a,rewritten_b,rewritten_c,nonce="3"*64,ok=False).stderr

 assert "FROZEN_MINORITY_C_ANCESTRY_REPLACED_HOLD" in assess(rewritten_a,rewritten_b,rewritten_c,ok=False).stderr
 # Rewriting the original caller-held C checkpoint/reference causes frozen-manifest mismatch.
 substituted_c_freeze=root/"substituted-C.freeze"
 substituted_c_freeze.write_text(run(B323,"freeze",rewritten_c[0],rewritten_c[1],session,"stdout").stdout)
 assert "OUTSIDE_PINNED_FREEZE_REPLACED_HOLD" in observe(rewritten_a,rewritten_b,rewritten_c,nonce="3"*64,fr=substituted_c_freeze,ok=False).stderr
 # Rebuild a matching local history with its own local highwater and rewritten pin.
 forged_registry=root/"forged-minority-ledger";forged_registry.mkdir()
 forged=observe(rewritten_a,rewritten_b,rewritten_c,nonce="f"*64,reg=forged_registry,pin=sha(substituted_c_freeze.read_bytes()),fr=substituted_c_freeze,mincp=rewritten_c[0],minref=rewritten_c[1]).stdout
 assert "FROZEN_MINORITY_CHALLENGE_RETAINED_HOLD" in forged and "independent_witnesses=0" in forged
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B324,"readback",forged_registry,tip324_2,ok=False).stderr
 forged_tip=capture324(forged_registry,"forged-tip")
 assert "EXACT_SOURCE_OWNED" in run(B324,"readback",forged_registry,forged_tip).stdout
 # Appending without altering original freeze is impossible after C rewrite.
 assert "NATIVE323_MINORITY_ANCESTRY_REJECTED_HOLD" in observe(rewritten_a,rewritten_b,rewritten_c,nonce="4"*64,ok=False).stderr

 assert "FROZEN_MINORITY_C_REFERENCE_REPLACED_HOLD" in assess(rewritten_a,rewritten_b,rewritten_c,minor=rewritten_c,ok=False).stderr
 assert "FROZEN_MINORITY_C_REFERENCE_REPLACED_HOLD" in assess(rewritten_a,rewritten_b,rewritten_c,f=freeze_c,minor=rewritten_c,ok=False).stderr
 # If every source-owned reference is controlled, a new self-consistent freeze can be made.
 freshly=assess(rewritten_a,rewritten_b,rewritten_c,f=substituted_c_freeze,minor=rewritten_c).stdout
 assert "FROZEN_MINORITY_C_SURVIVES_HOLD" in freshly and "independent_witnesses=0" in freshly
 assert "C_NATIVE320_ANCESTRY_REJECTED_HOLD" in compare(rewritten_a,rewritten_b,original["C"],ok=False).stderr
 fully_replaced=compare(rewritten_a,rewritten_b,rewritten_c).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in fully_replaced
 assert "independent_witnesses=0" in fully_replaced and "winner=NONE" in fully_replaced
 # Different, independently re-signed A/B worlds produce no shared structural majority.
 install("B",challenges[:2],"attacker-B-other")
 no_quorum_b=make("B","forked-B")
 disagree=compare(rewritten_a,no_quorum_b,rewritten_c).stdout
 assert "TWO_MATCHING_AC_ONE_DIVERGENT_B_HOLD" in disagree
 # A read-only observation can never claim independent witness authority.
 evidence={"schema":"sapphon-326-issuer-key-lineage-v1","real_issuer_ed25519_signed_challenges":True,"dual_signed_issuer_rotation":True,"generation_1_to_2":True,"retired_issuer_rejected":True,"stale_issuer_anchor_rejected":True,"stale_issuer_head_rejected":True,"issuer_registry_pins_source_owned":True,"signed_challenge_consumed_by_native324":True,"separate_signed_challenges_across_two_reconciliation_sessions":True,"wrong_issuer_signature_rejected":True,"pinned_issuer_key_substitution_rejected":True,"stale_signed_highwater_rejected":True,"frozen_minority_pin_change_rejected":True,"signed_nonce_replay_rejected_by_native324":True,"independent_issuer_custody_authenticated":False,"two_distinct_challenges_retained":True,"replay_across_sessions_rejected":True,"stale_expected_head_rejected":True,"caller_pinned_freeze_substitution_detected":True,"prior_minority_survives_majority_rewrite":True,"minority_replacement_fails_against_original_freeze":True,"detached_highwater_mismatch_detected":True,"total_source_owned_world_replacement_escapes_with_changed_pins":True,"frozen_minority_survives_ab_rewriting":True,"minority_replacement_detected_against_original_freeze":True,"substituted_minority_reference_rejected":True,"fully_replaced_freeze_and_sources_can_pass_source_owned_check":True,
 "synthetic_sha256_receipt_archives":True,
 "native319_and_320_validated_for_each_copy":True,
 "six_directional_ancestry_checks":True,
 "three_matching_copies_no_quorum":True,
 "ancestor_descendant_directions_checked":True,
 "two_coordinated_rewrites_vs_frozen_minority_detected":True,
 "old_majority_reference_fails_after_rewrite":True,
 "wrong_reference_slot_rejected":True,
 "altered_reference_rejected":True,
 "stale_detached_tip_rejected":True,
 "original_minority_reference_detects_later_replacement":True,
 "rewritten_all_three_ledgers_and_local_pins_appear_consistent":True,
 "no_independent_signers_proven":True,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>9:
  p=pathlib.Path(sys.argv[9]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_326_ISSUER_GENERATION_LINEAGE_HOLD")
