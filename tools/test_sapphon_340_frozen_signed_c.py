#!/usr/bin/env python3
"""SAPPHON-339 native three-ledger structural triangulation, not independent custody.
SHA-256-valid synthetic SAPPHON337 receipt rows are structural fixtures, NOT historical Ed25519 signatures.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b340 b339 b338 b337 [evidence]")
B340,B339,B338,B337=[pathlib.Path(s).resolve() for s in sys.argv[1:5]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((tuple(map(str,args)),p.returncode,p.stdout,p.stderr))
 return p
def ledger(nonces,variant="original"):
 prev="0"*64;out=b""
 for i,nonce in enumerate(nonces,1):
  fields=["SAPPHON337","1",str(i),nonce,sha(b"shared_original_dual_cp_336"),sha(f"{variant}-issuer-{i}".encode()),prev]
  body="|".join(fields);prev=sha(body.encode())
  out+=(body+"|"+prev+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon339-") as d:
 root=pathlib.Path(d);dirs={s:root/("archive-"+s) for s in "ABC"}
 for p in dirs.values():p.mkdir()
 nonces=["a"*64,"b"*64,"c"*64]
 def install(slot,values,variant="original"):
  (dirs[slot]/"dual-history-challenges-337.log").write_bytes(ledger(values,variant))
 def bundle(slot,label,session="d"*64):
  reg=dirs[slot];tip=root/(label+".tip337");cp=root/(label+".cp338");reference=root/(label+".ref339")
  tip.write_text(run(B337,"capture",reg,"stdout").stdout)
  cp.write_text(run(B338,"capture",B337,reg,tip,session,"stdout").stdout)
  reference.write_text(run(B339,"reference",slot,cp,"stdout").stdout)
  return (cp,reference,reg,tip)
 def compare(a,b,c,ok=True):return run(B339,"triangulate",B338,B337,*a,*b,*c,ok=ok)
 for s in "ABC":install(s,nonces[:1])
 original={s:bundle(s,"original-"+s) for s in "ABC"}
 original_c=original["C"]
 frozen_c_manifest=root/"original-C.freeze340"
 frozen_c_manifest.write_text(run(B340,"freeze",original_c[0],original_c[1],"d"*64,"stdout").stdout)
 def assess(a,b,c,freeze=frozen_c_manifest,frozen=original_c,ok=True):
  return run(B340,"assess",freeze,frozen[0],frozen[1],B339,B338,B337,*a,*b,*c,ok=ok)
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
 assert "NATIVE338_A_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(original["A"],evil_b,original["C"],ok=False).stderr
 majority=compare(evil_a,evil_b,original["C"]).stdout
 assert "TWO_MATCHING_AB_DIVERGENT_C_HOLD" in majority
 assert "ab=EQUAL" in majority and "ba=EQUAL" in majority
 assert all(x+"=FORK" in majority for x in ["ac","ca","bc","cb"])
 assert "majority_is_quorum=false" in majority and "recovery_authorized=false" in majority
 minority_survival=assess(evil_a,evil_b,original_c).stdout
 assert "FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD" in minority_survival
 assert "TWO_MATCHING_AB_DIVERGENT_C_HOLD" in minority_survival
 assert "recovery_authorized=false" in minority_survival

 # Source-owned reference slot can never silently be reassigned or edited.
 wrong=root/"wrong-slot.ref339"
 wrong.write_text(run(B339,"reference","B",evil_a[0],"stdout").stdout)
 assert "REFERENCE_A_SUBSTITUTED_HOLD" in compare((evil_a[0],wrong,evil_a[2],evil_a[3]),evil_b,original["C"],ok=False).stderr
 damaged=root/"damaged.ref339"
 damaged.write_text(evil_b[1].read_text().replace("rows=2","rows=9"))
 assert "REFERENCE_B_SUBSTITUTED_HOLD" in compare(evil_a,(evil_b[0],damaged,evil_b[2],evil_b[3]),original["C"],ok=False).stderr
 # Replacing current tip with original anchor fails independent native 337 readback.
 assert "NATIVE338_B_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,(evil_b[0],evil_b[1],evil_b[2],original["B"][3]),original["C"],ok=False).stderr
 # Coordinated controller also changes C: unchanged C checkpoint must refuse replacement.
 install("C",nonces[:2],"attacker-same")
 new_c=bundle("C","evil-C")
 assert "FROZEN_SIGNED_MINORITY_C_ANCESTRY_REPLACED_HOLD" in assess(evil_a,evil_b,new_c,ok=False).stderr
 attacker_freeze=root/"attacker-C.freeze340"
 attacker_freeze.write_text(run(B340,"freeze",new_c[0],new_c[1],"d"*64,"stdout").stdout)
 assert "FROZEN_SIGNED_MINORITY_C_REFERENCE_REPLACED_HOLD" in assess(evil_a,evil_b,new_c,frozen=new_c,ok=False).stderr
 hostile_qualified=assess(evil_a,evil_b,new_c,freeze=attacker_freeze,frozen=new_c).stdout
 assert "FROZEN_SIGNED_MINORITY_C_SURVIVES_HOLD" in hostile_qualified
 assert "independent_witnesses=0" in hostile_qualified and "recovery_authorized=false" in hostile_qualified

 assert "NATIVE338_C_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,evil_b,original["C"],ok=False).stderr
 forged=compare(evil_a,evil_b,new_c).stdout
 assert "THREE_MATCHING_SOURCE_OWNED_HOLD" in forged
 assert "independently_authenticated_copies=0" in forged
 assert "winner=NONE" in forged and "decision=HOLD" in forged
 # A different B rewrite forks all other pairs while two matching AC remain a local-only pair.
 install("B",nonces[:2],"attacker-different")
 divergent_b=bundle("B","divergent-B")
 diverged=compare(evil_a,divergent_b,new_c).stdout
 assert "TWO_MATCHING_AC_DIVERGENT_B_HOLD" in diverged
 # Malformed row is rejected by native 337 before triangulation.
 (dirs["B"]/"dual-history-challenges-337.log").write_bytes(b"forged\n")
 assert "NATIVE338_B_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(evil_a,divergent_b,new_c,ok=False).stderr
 evidence={"schema":"sapphon-340-frozen-signed-minority-c-survival-v1","original_c_frozen_manifest":True,"ab_rewrite_original_c_survives":True,"later_c_replacement_original_frozen_prefix_rejected":True,"caller_controlled_total_repinning_locally_consistent":True,,
  "native_337_338_source_owned_ancestry":True,"six_directional_relationships":True,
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
 print("SAPPHON_340_FROZEN_SIGNED_MINORITY_C_SURVIVAL_HOLD")
