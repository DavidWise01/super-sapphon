#!/usr/bin/env python3
"""SAPPHON-309 — two detached reference exchanges over native 307/308 histories.
Structural synthetic SHA-256 records; no fresh Ed25519 or external custody.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage b309 b308 b307 [evidence]")
B309,B308,B307=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def sha(data):return hashlib.sha256(data).hexdigest()
def run(*args,ok=True):
 result=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=25)
 if (result.returncode==0)!=ok:raise AssertionError((args,result.returncode,result.stdout,result.stderr))
 return result
def ledger(entries):
 prev="0"*64;out=b""
 for n,(nonce,pair) in enumerate(entries,1):
  f=["SAPPHON307","1",str(n),nonce,pair]+[sha(f"{n}:{i}".encode()) for i in range(8)]+[prev]
  body="|".join(f);out+=(body+"|"+sha(body.encode())+"\n").encode();prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon309-") as tmp:
 root=pathlib.Path(tmp);arc=root/"receipt-archive";arc.mkdir()
 first=[("a"*64,"b"*64)]
 second=first+[("c"*64,"d"*64)]
 forged=[("f"*64,"e"*64)]
 def set_history(e): (arc/"custody-pairs.log").write_bytes(ledger(e))
 def tip(label):
  f=root/(label+".tip")
  f.write_text(run(B307,"capture",arc,"stdout").stdout)
  return f
 def capture(label,nonce,tip_anchor):
  f=root/(label+".checkpoint")
  f.write_text(run(B308,"capture",B307,arc,tip_anchor,nonce,"stdout").stdout)
  return f
 def reference(label,slot,checkpoint):
  f=root/(label+".reference")
  f.write_text(run(B309,"reference",slot,checkpoint,"stdout").stdout)
  return f
 def compare(cp_a,ref_a,cp_b,ref_b,current_tip,ok=True):
  return run(B309,"compare",B308,B307,arc,current_tip,cp_a,ref_a,cp_b,ref_b,ok=ok)
 set_history(first)
 a1=tip("first")
 cp1=capture("first","1"*64,a1)
 ref1=reference("first","A",cp1)
 ref1b=reference("first-b","B",cp1)
 assert "MATCHED_CHECKPOINT_ANCESTRY_HOLD" in compare(cp1,ref1,cp1,ref1b,a1).stdout
 set_history(second)
 a2=tip("later")
 cp2=capture("later","1"*64,a2)
 ref2=reference("later","B",cp2)
 aligned=compare(cp1,ref1,cp2,ref2,a2).stdout
 assert "A_ANCESTOR_OF_B_HOLD" in aligned,aligned
 assert "APPEND_ONLY_EXTENSION_HOLD" in aligned,aligned
 assert "independent_witnesses=0" in aligned and "quorum_authority=NONE" in aligned
 ref2a=reference("later-a","A",cp2)
 assert "B_ANCESTOR_OF_A_HOLD" in compare(cp2,ref2a,cp1,ref1b,a2).stdout
 cp_other=capture("other-challenge","2"*64,a2)
 ref_other=reference("other-b","B",cp_other)
 assert "CROSS_SESSION_CHALLENGE_MISMATCH_HOLD" in compare(cp1,ref1,cp_other,ref_other,a2).stdout
 # A forged or mismatched reference is rejected before any candidate is promoted.
 bad=root/"bad-reference";bad.write_text(ref2.read_text().replace("checkpoint_sha256=","checkpoint_fake=",1))
 assert "DETACHED_REFERENCE_MISMATCH_HOLD" in compare(cp1,ref1,cp2,bad,a2,ok=False).stderr
 assert "DETACHED_REFERENCE_MISMATCH_HOLD" in compare(cp2,ref2,cp1,ref1b,a2,ok=False).stderr
 # Roll back a locally valid prefix, leave the later checkpoint and reference retained.
 set_history(first)
 assert "NATIVE308_ANCESTRY_OR_TIP_REJECTED_HOLD" in compare(cp1,ref1,cp2,ref2,a1,ok=False).stderr
 assert "NATIVE308_ANCESTRY_OR_TIP_REJECTED_HOLD" in compare(cp1,ref1,cp2,ref2,a2,ok=False).stderr
 # Rewrite all archive bytes; old caller refs must now fail ancestry verification.
 set_history(forged)
 forged_tip=tip("forged")
 assert "NATIVE308_ANCESTRY_OR_TIP_REJECTED_HOLD" in compare(cp1,ref1,cp2,ref2,forged_tip,ok=False).stderr
 # The same controller can replace BOTH checkpoint+reference observations:
 # local validity remains, but external independence is never admitted.
 cp_forged=capture("forged","1"*64,forged_tip)
 r_forged_a=reference("forged-a","A",cp_forged)
 r_forged_b=reference("forged-b","B",cp_forged)
 outcome=compare(cp_forged,r_forged_a,cp_forged,r_forged_b,forged_tip).stdout
 assert "MATCHED_CHECKPOINT_ANCESTRY_HOLD" in outcome
 assert "independent_authentication=UNVERIFIED" in outcome and "recovery_authorized=false" in outcome
 evidence={"schema":"sapphon-309-checkpoint-exchange-v1",
 "same_checkpoint_agreement":True,"older_checkpoint_ancestor":True,
 "reverse_prefix_comparison":True,"distinct_challenges_retained_not_admitted":True,
 "altered_or_swapped_references_rejected":True,"rollback_below_checkpoint_rejected":True,
 "substituted_ancestor_rejected_with_retained_refs":True,
 "coordinated_replacement_of_history_both_checkpoints_and_refs_escapes_local_detection":True,
 "native_307_308_history_qualified":True,"new_signatures_in_this_test":False,
 "independently_authenticated_external_references":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  path=pathlib.Path(sys.argv[4]);path.parent.mkdir(parents=True,exist_ok=True)
  path.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_309_TWO_CHECKPOINT_REFERENCE_EXCHANGE_HOLD")
