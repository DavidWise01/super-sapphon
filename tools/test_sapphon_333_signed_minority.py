#!/usr/bin/env python3
"""SAPPHON-332 native three-ledger structural triangulation, not independent custody.
SHA-256-valid synthetic SAPPHON329 receipts are NOT fresh Ed25519 proofs.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b333 b332 b330 b329 [evidence]")
B333,B332,B330,B329=[pathlib.Path(s).resolve() for s in sys.argv[1:5]]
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
 assert "FROZEN_SIGNED_MINORITY_C_ANCESTRY_REPLACED_HOLD" in assess(evil_a,evil_b,new_c,ok=False).stderr
 substituted_freeze=root/"substituted.freeze333"
 substituted_freeze.write_text(run(B333,"freeze",new_c[0],new_c[1],"d"*64,"stdout").stdout)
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
 evidence={"schema":"sapphon-333-frozen-signed-minority-v1","original_frozen_c_survives_ab_rewrite":True,"frozen_c_replacement_rejected":True,"new_c_reference_substitution_rejected_against_original_freeze":True,"full_local_reference_replacement_still_non_authoritative":True,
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
 if len(sys.argv)>5:
  p=pathlib.Path(sys.argv[5]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_333_FROZEN_SIGNED_MINORITY_SURVIVAL_HOLD")
