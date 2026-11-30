#!/usr/bin/env python3
"""SAPPHON-322: three source-owned receipt archives, six directional ancestry classifications.
Synthetic SHA-256-valid rows do not independently authenticate historical Ed25519 custodians.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage test.py b323 b322 b320 b319 [evidence]")
B323,B322,B320,B319=[pathlib.Path(s).resolve() for s in sys.argv[1:5]]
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
 assert "FROZEN_MINORITY_C_ANCESTRY_REPLACED_HOLD" in assess(rewritten_a,rewritten_b,rewritten_c,ok=False).stderr
 # Rewriting the original caller-held C checkpoint/reference causes frozen-manifest mismatch.
 substituted_c_freeze=root/"substituted-C.freeze"
 substituted_c_freeze.write_text(run(B323,"freeze",rewritten_c[0],rewritten_c[1],session,"stdout").stdout)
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
 evidence={"schema":"sapphon-323-frozen-minority-survival-v1","frozen_minority_survives_ab_rewriting":True,"minority_replacement_detected_against_original_freeze":True,"substituted_minority_reference_rejected":True,"fully_replaced_freeze_and_sources_can_pass_source_owned_check":True,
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
 if len(sys.argv)>5:
  p=pathlib.Path(sys.argv[5]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_323_FROZEN_MINORITY_SURVIVAL_HOLD")
