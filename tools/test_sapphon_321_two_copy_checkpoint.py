#!/usr/bin/env python3
"""SAPPHON-321: real native 319/320/321 checkpoint exchange against synthetic hash-valid rows.
No newly authenticated Ed25519 receipts or independent custody are claimed.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage test.py b321 b320 b319 [evidence]")
B321,B320,B319=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(challenges,variant="original"):
 prev="0"*64;out=b""
 for i,nonce in enumerate(challenges,1):
  cols=["SAPPHON319","1",str(i),nonce]
  cols.extend(sha(f"{variant}/{i}/{j}".encode()) for j in range(7))
  cols.append(prev)
  body="|".join(cols);prev=sha(body.encode())
  out+=(body+"|"+prev+"\n").encode()
 return out
with tempfile.TemporaryDirectory(prefix="sapphon321-") as td:
 root=pathlib.Path(td);registry=root/"receipts";registry.mkdir()
 archive=registry/"custody-receipt-pairs.log"
 nonces=["a"*64,"b"*64,"c"*64]
 session="d"*64
 def install(rows,variant="original"):
  archive.write_bytes(ledger(rows,variant))
 def capture_tip(label):
  p=root/(label+".tip")
  p.write_text(run(B319,"capture",registry,"stdout").stdout)
  return p
 def checkpoint(label,tip,challenge=session):
  p=root/(label+".checkpoint")
  p.write_text(run(B320,"capture",B319,registry,tip,challenge,"stdout").stdout)
  return p
 def ref(slot,cp,label):
  p=root/(label+".reference")
  p.write_text(run(B321,"reference",slot,cp,"stdout").stdout)
  return p
 def compare(cp_a,ref_a,cp_b,ref_b,tip,ok=True):
  return run(B321,"compare",B320,B319,registry,tip,cp_a,ref_a,cp_b,ref_b,ok=ok)
 install(nonces[:1]);tip1=capture_tip("tip1")
 cp1=checkpoint("cp1",tip1);a=ref("A",cp1,"a1");b1=ref("B",cp1,"b1")
 matched=compare(cp1,a,cp1,b1,tip1).stdout
 assert "MATCHED_RECEIPT_CHECKPOINT_ANCESTRY_HOLD" in matched
 assert "independent_witnesses=0" in matched and "recovery_authorized=false" in matched
 install(nonces[:2]);tip2=capture_tip("tip2")
 cp2=checkpoint("cp2",tip2);b2=ref("B",cp2,"b2")
 forward=compare(cp1,a,cp2,b2,tip2).stdout
 assert "A_ANCESTOR_OF_B_HOLD" in forward
 assert "rows_a=1" in forward and "rows_b=2" in forward
 reverse_a=ref("A",cp2,"a2");reverse_b=ref("B",cp1,"b-old")
 reverse=compare(cp2,reverse_a,cp1,reverse_b,tip2).stdout
 assert "B_ANCESTOR_OF_A_HOLD" in reverse
 install(nonces);tip3=capture_tip("tip3")
 assert "A_ANCESTOR_OF_B_HOLD" in compare(cp1,a,cp2,b2,tip3).stdout
 # Valid checkpoints with different caller challenges do not imply a cross-session election.
 other_cp=checkpoint("other-caller-challenge",tip3,challenge="e"*64)
 other_ref=ref("B",other_cp,"other-ref")
 assert "CROSS_SESSION_CHALLENGE_DISAGREEMENT_HOLD" in compare(cp1,a,other_cp,other_ref,tip3).stdout
 # Swapping slot references and corrupting checkpoint bytes fails before native verification.
 assert "REFERENCE_A_ALTERED_OR_WRONG_SLOT_HOLD" in compare(cp1,b1,cp2,b2,tip3,ok=False).stderr
 damaged=root/"damaged.checkpoint"
 damaged.write_text(cp1.read_text().replace("head=","modified_head=",1))
 assert "CHECKPOINT_HEAD_HOLD" in compare(damaged,a,cp2,b2,tip3,ok=False).stderr
 altered_ref=root/"altered.reference"
 altered_ref.write_text(a.read_text().replace("checkpoint_sha256=","broken=",1))
 assert "REFERENCE_A_ALTERED_OR_WRONG_SLOT_HOLD" in compare(cp1,altered_ref,cp2,b2,tip3,ok=False).stderr
 # Local archive rollback is rejected against current detached tip.
 install(nonces[:1]);assert "NATIVE320_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(cp1,a,cp2,b2,tip3,ok=False).stderr
 # Attacker rewrites all historic rows, both source-owned checkpoints, and both references.
 install(nonces[:2],variant="coordinated")
 rewritten_tip=capture_tip("rewritten-tip")
 assert "NATIVE320_HISTORICAL_PREFIX_REJECTED_HOLD" in compare(cp1,a,cp2,b2,rewritten_tip,ok=False).stderr
 new1=checkpoint("attacker-cp1",rewritten_tip)
 new2=checkpoint("attacker-cp2",rewritten_tip)
 newa=ref("A",new1,"attacker-a");newb=ref("B",new2,"attacker-b")
 forged=compare(new1,newa,new2,newb,rewritten_tip).stdout
 assert "MATCHED_RECEIPT_CHECKPOINT_ANCESTRY_HOLD" in forged
 assert "independent_witnesses=0" in forged and "quorum_authority=NONE" in forged
 assert "recovery_authorized=false" in forged
 evidence={"schema":"sapphon-321-two-copy-checkpoint-reconciliation-v1",
  "native_319_320_321_structural_qualification":True,
  "matched_two_copies":True,
  "a_ancestor_of_b":True,"b_ancestor_of_a":True,
  "cross_session_challenge_disagreement":True,
  "wrong_reference_slot_rejected":True,
  "modified_checkpoint_rejected":True,
  "modified_reference_rejected":True,
  "source_owned_rollback_rejected":True,
  "coordinated_archive_rewrite_detected_against_original_copies":True,
  "coordinated_archive_and_both_copy_replacement_undetectable_locally":True,
  "fresh_ed25519_signatures_in_regression":False,
  "independently_authenticated_custody":False,
  "independent_witnesses":0,"quorum_authority":"NONE",
  "admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  p=pathlib.Path(sys.argv[4]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_321_TWO_COPY_RECONCILIATION_HOLD")
