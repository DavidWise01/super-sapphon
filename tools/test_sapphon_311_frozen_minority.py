#!/usr/bin/env python3
"""SAPPHON-311: two source-owned archives rewritten to same history, C frozen.
Independent custody is simulated only: all references are local caller-retained files.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage test.py b311 b308 b307 [evidence]")
B311,B308,B307=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(entries):
 prev="0"*64;out=b""
 for n,(nonce,pair) in enumerate(entries,1):
  fields=["SAPPHON307","1",str(n),nonce,pair]+[sha(f"{n}_{k}".encode()) for k in range(8)]+[prev]
  body="|".join(fields)
  out+=(body+"|"+sha(body.encode())+"\n").encode()
  prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon311-") as temp:
 root=pathlib.Path(temp)
 dirs=[root/("archive"+name) for name in "ABC"]
 for d in dirs:d.mkdir()
 checkpoint_nonce="c"*64
 original=[("a"*64,"b"*64)]
 rewritten=[("f"*64,"e"*64)]
 def install(index,entries,label):
  d=dirs[index]
  (d/"custody-pairs.log").write_bytes(ledger(entries))
  t=root/(label+".tip")
  t.write_text(run(B307,"capture",d,"stdout").stdout)
  c=root/(label+".checkpoint")
  c.write_text(run(B308,"capture",B307,d,t,checkpoint_nonce,"stdout").stdout)
  return [d,t,c]
 orig=[install(i,original,"original-"+str(i)) for i in range(3)]
 def flatten(records):
  return [v for triplet in records for v in triplet]
 def assess(records,pinned,ok=True):
  return run(B311,"assess",B308,B307,pinned,*flatten(records),ok=ok)
 freeze=root/"outside-majority-rewrite.freeze"
 freeze.write_text(run(B311,"freeze",orig[0][2],orig[0][1],orig[1][2],orig[1][1],orig[2][2],orig[2][1],"stdout").stdout)
 exact=assess(orig,freeze).stdout
 assert "THREE_FROZEN_REFERENCES_INTACT_HOLD" in exact
 assert "frozen_a=true" in exact and "frozen_b=true" in exact and "frozen_c=true" in exact
 # Attack two source-owned archives AND their associated detached tip/checkpoint.
 changed_a=install(0,rewritten,"changed-A")
 changed_b=install(1,rewritten,"changed-B")
 attack=[changed_a,changed_b,orig[2]]
 result=assess(attack,freeze).stdout
 assert "TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD" in result,result
 assert "frozen_a=false" in result and "frozen_b=false" in result and "frozen_c=true" in result
 assert "majority_ab_agree=true" in result and "minority_retained=true" in result
 assert "structural_majority_authority=NONE" in result and "independent_witnesses=0" in result
 assert "recovery_authorized=false" in result and "decision=HOLD" in result
 # Retained original A checkpoint cannot validate over attacker rewritten archive.
 old_checkpoint=[dirs[0],changed_a[1],orig[0][2]]
 assert "NATIVE308_LINEAGE_REJECTED_HOLD" in assess([old_checkpoint,changed_b,orig[2]],freeze,ok=False).stderr
 # Adversary replacing the reference as well can fabricate a new fully matched "freeze".
 replaced=root/"controller-replaced.freeze"
 replaced.write_text(run(B311,"freeze",changed_a[2],changed_a[1],changed_b[2],changed_b[1],orig[2][2],orig[2][1],"stdout").stdout)
 after=assess(attack,replaced).stdout
 assert "THREE_FROZEN_REFERENCES_INTACT_HOLD" in after
 assert "independent_witnesses=0" in after and "quorum_authority=NONE" in after
 # An altered original retained manifest without its canonical digest must fail.
 tamper=root/"tampered.freeze"
 tamper.write_text(freeze.read_text().replace("checkpoint_sha256=","checkpoint_invalid=",1))
 assert "FREEZE_CHECKPOINT_HOLD" in assess(attack,tamper,ok=False).stderr
 # A fully attacker-replaced original minority can also be made structurally self-consistent.
 changed_c=install(2,rewritten,"changed-C")
 all_changed=assess([changed_a,changed_b,changed_c],freeze).stdout
 assert "ALL_FROZEN_REFERENCES_CHANGED_HOLD" in all_changed
 assert orig[2][2].read_bytes()!=changed_c[2].read_bytes()
 report={"schema":"sapphon-311-frozen-minority-v1",
 "three_frozen_initially_valid":True,
 "two_matching_majority_archives_rewritten":True,
 "third_minority_checkpoint_unchanged_and_retained":True,
 "majority_agreement_does_not_authorize_recovery":True,
 "unchanged_frozen_manifest_flags_majority_rewrite":True,
 "original_checkpoint_rejected_over_rewritten_history":True,
 "tampered_manifest_rejected":True,
 "coordinated_manifest_replacement_escapes_local_detection":True,
 "all_three_source_owned_histories_replaced":True,
 "external_immutable_custody":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  p=pathlib.Path(sys.argv[4]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_311_TWO_REWRITTEN_ONE_FROZEN_MINORITY_HOLD")
