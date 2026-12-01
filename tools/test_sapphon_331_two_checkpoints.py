#!/usr/bin/env python3
"""SAPPHON-331: two detached checkpoints over real SAPPHON-329 chain structural audit.
Synthetic SHA256 ledger entries used to isolate ancestry; no fresh historical Ed25519 claims.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage b331 b330 b329 [evidence]")
B331,B330,B329=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((tuple(map(str,args)),p.returncode,p.stdout,p.stderr))
 return p
def chain(challenges,variant="original"):
 prior="0"*64;out=b""
 for i,nonce in enumerate(challenges,1):
  fields=["SAPPHON329","1",str(i),nonce,sha(f"cp:{variant}:{i}".encode()),sha(f"key:{variant}:{i}".encode()),prior]
  body="|".join(fields);prior=sha(body.encode());out+=(body+"|"+prior+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon331-") as t:
 root=pathlib.Path(t);reg=root/"signed";reg.mkdir()
 ledger=reg/"signed-dual-challenges.log"
 def install(nonces,variant="original"):ledger.write_bytes(chain(nonces,variant))
 def tip(label):
  p=root/(label+".tip329");p.write_text(run(B329,"capture",reg,"stdout").stdout);return p
 def cp(label,anchor,session="d"*64):
  p=root/(label+".checkpoint330")
  p.write_text(run(B330,"capture",B329,reg,anchor,session,"stdout").stdout);return p
 def ref(label,slot,check):
  p=root/(label+".reference331")
  p.write_text(run(B331,"reference",slot,check,"stdout").stdout);return p
 def compare(a,ar,b,br,current,ok=True):
  return run(B331,"compare",B330,B329,reg,current,a,ar,b,br,ok=ok)
 challenges=["1"*64,"2"*64,"3"*64]
 install(challenges[:1]);t1=tip("tip1")
 cp1=cp("cp1",t1);a1=ref("a1","A",cp1);b1=ref("b1","B",cp1)
 first=compare(cp1,a1,cp1,b1,t1).stdout
 assert "MATCHED_FROZEN_SIGNED_HISTORY_HOLD" in first
 assert "independently_authenticated_references=0" in first and "decision=HOLD" in first
 install(challenges[:2]);t2=tip("tip2")
 cp2=cp("cp2",t2);b2=ref("b2","B",cp2);a2=ref("a2","A",cp2)
 assert "A_ANCESTOR_OF_B_HOLD" in compare(cp1,a1,cp2,b2,t2).stdout
 old_b=ref("old-b","B",cp1)
 assert "B_ANCESTOR_OF_A_HOLD" in compare(cp2,a2,cp1,old_b,t2).stdout
 cp2_diff=cp("session-b",t2,session="e"*64)
 b_diff=ref("diff-b","B",cp2_diff)
 distinct=compare(cp2,a2,cp2_diff,b_diff,t2).stdout
 assert "DISTINCT_SESSIONS_NO_INDEPENDENCE" in distinct
 assert "MATCHED_FROZEN_SIGNED_HISTORY_HOLD" in distinct
 install(challenges);t3=tip("tip3")
 assert "A_ANCESTOR_OF_B_HOLD" in compare(cp1,a1,cp2,b2,t3).stdout
 assert "REFERENCE_A_SUBSTITUTED_HOLD" in compare(cp1,b1,cp2,b2,t3,ok=False).stderr
 altered_ref=root/"altered.ref";altered_ref.write_text(a1.read_text().replace("rows=1","rows=9"))
 assert "REFERENCE_A_SUBSTITUTED_HOLD" in compare(cp1,altered_ref,cp2,b2,t3,ok=False).stderr
 assert "NATIVE330_FROZEN_PREFIX_REJECTED_HOLD" in compare(cp1,a1,cp2,b2,t1,ok=False).stderr
 original=ledger.read_bytes()
 install(challenges[:1]);rolled=tip("rolled")
 assert "NATIVE330_FROZEN_PREFIX_REJECTED_HOLD" in compare(cp1,a1,cp2,b2,rolled,ok=False).stderr
 install(challenges,"resigned");replaced=tip("rewritten")
 assert "NATIVE330_FROZEN_PREFIX_REJECTED_HOLD" in compare(cp1,a1,cp2,b2,replaced,ok=False).stderr
 # Replace ledger and both retained copies to form a coherent attacker-owned history.
 attacker_cp=cp("attacker",replaced)
 attacker_a=ref("attacker-a","A",attacker_cp)
 attacker_b=ref("attacker-b","B",attacker_cp)
 forged=compare(attacker_cp,attacker_a,attacker_cp,attacker_b,replaced).stdout
 assert "MATCHED_FROZEN_SIGNED_HISTORY_HOLD" in forged
 assert "independent_witnesses=0" in forged and "recovery_authorized=false" in forged
 ledger.write_bytes(original)
 assert "MATCHED_FROZEN_SIGNED_HISTORY_HOLD" in compare(cp2,a2,cp2,b2,t3).stdout
 evidence={"schema":"sapphon-331-two-frozen-signed-reference-v1",
   "source_owned_329_330_native_audit":True,
   "two_matching_snapshots":True,"both_ancestor_directions":True,
   "cross_session_equality_without_independence":True,
   "wrong_reference_slot_rejected":True,"reference_tamper_rejected":True,
   "stale_current_tip_rejected":True,"ledger_rollback_rejected":True,
   "coordinated_rewrite_rejected_against_original_references":True,
   "all_local_ledger_and_pins_rewrite_can_match":True,
   "synthetic_receipt_rows_no_new_ed25519":True,"independent_witnesses":0,
   "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
   "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  p=pathlib.Path(sys.argv[4]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_331_TWO_FROZEN_REFERENCES_HOLD")
