#!/usr/bin/env python3
"""SAPPHON-312 frozen minority continuity, full rewrite and reference replacement boundary."""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage test b312 b311 b308 b307 [evidence]")
B312,B311,B308,B307=[pathlib.Path(v).resolve() for v in sys.argv[1:5]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(entries):
 prev="0"*64;output=b""
 for n,(nonce,pair) in enumerate(entries,1):
  parts=["SAPPHON307","1",str(n),nonce,pair]+[sha(f"{n}_{i}".encode()) for i in range(8)]+[prev]
  body="|".join(parts);output+=(body+"|"+sha(body.encode())+"\n").encode();prev=sha(body.encode())
 return output
with tempfile.TemporaryDirectory(prefix="sapphon312-") as temp:
 root=pathlib.Path(temp);directories=[root/("archive"+x) for x in "ABC"]
 for d in directories:d.mkdir()
 original=[("a"*64,"b"*64)];altered=[("f"*64,"e"*64)]
 def install(i,entries,name):
  directory=directories[i]
  (directory/"custody-pairs.log").write_bytes(ledger(entries))
  tip=root/(name+".tip");tip.write_text(run(B307,"capture",directory,"stdout").stdout)
  cp=root/(name+".cp")
  cp.write_text(run(B308,"capture",B307,directory,tip,"c"*64,"stdout").stdout)
  return [directory,tip,cp]
 def flat(records):return [x for group in records for x in group]
 def freeze(records,label):
  p=root/(label+".freeze")
  p.write_text(run(B311,"freeze",records[0][2],records[0][1],records[1][2],records[1][1],records[2][2],records[2][1],"stdout").stdout)
  return p
 def snapshot(records,fr,label):
  p=root/(label+".snap")
  p.write_text(run(B312,"snapshot",B311,B308,B307,fr,*flat(records),"stdout").stdout)
  return p
 def compare(snap,records,fr,ok=True):
  return run(B312,"compare",snap,B311,B308,B307,fr,*flat(records),ok=ok)
 frozen=[install(i,original,"original"+str(i)) for i in range(3)]
 retained=freeze(frozen,"retained")
 rewrite_a=install(0,altered,"rewriteA")
 rewrite_b=install(1,altered,"rewriteB")
 phase_one=[rewrite_a,rewrite_b,frozen[2]]
 snap=snapshot(phase_one,retained,"minority-intact")
 assert "FROZEN_MINORITY_CONTINUES_HOLD" in compare(snap,phase_one,retained).stdout
 assert "minority_checkpoint_unchanged=true" in compare(snap,phase_one,retained).stdout
 # A and B may be further replaced, but the original C still retains exact continuity.
 rewrite_a2=install(0,[("d"*64,"1"*64)],"rewriteA2")
 rewrite_b2=install(1,[("d"*64,"1"*64)],"rewriteB2")
 phase_two=[rewrite_a2,rewrite_b2,frozen[2]]
 assert "FROZEN_MINORITY_CONTINUES_HOLD" in compare(snap,phase_two,retained).stdout
 # A third coordinated rewrite mutates C, whose originally retained checkpoint is still in the freeze.
 rewrite_c=install(2,altered,"rewriteC")
 all_rewritten=[rewrite_a2,rewrite_b2,rewrite_c]
 out=compare(snap,all_rewritten,retained).stdout
 assert "FROZEN_MINORITY_REPLACED_HOLD" in out
 assert "minority_checkpoint_unchanged=false" in out
 assert "independent_witnesses=0" in out and "recovery_authorized=false" in out
 # Replacement of the original manifest, but not the snapshot, must be rejected.
 new_freeze=freeze(all_rewritten,"rewritten")
 assert "RETAINED_FREEZE_MANIFEST_REPLACED_HOLD" in compare(snap,all_rewritten,new_freeze,ok=False).stderr
 # Replacement of snapshot AND freeze escapes local detection; remains non-authoritative.
 attacker_snapshot=snapshot(all_rewritten,new_freeze,"attacker")
 forged=compare(attacker_snapshot,all_rewritten,new_freeze).stdout
 assert "FROZEN_MINORITY_CONTINUES_HOLD" in forged
 assert "quorum_authority=NONE" in forged
 # Damaged history ancestry still fails native checking.
 (directories[2]/"custody-pairs.log").write_bytes(b"invalid\n")
 assert "NATIVE311_REJECTED_HOLD" in compare(attacker_snapshot,all_rewritten,new_freeze,ok=False).stderr
 summary={"schema":"sapphon-312-minority-continuity-v1",
 "frozen_minority_survives_two_majority_revisions":True,
 "minority_replacement_detected_with_retained_manifest":True,
 "original_manifest_replacement_rejected":True,
 "full_rewrite_and_snapshot_replacement_escapes_local_detection":True,
 "invalid_archive_ancestry_rejected":True,
 "independently_authenticated_external_custody":False,
 "independent_witnesses":0,"quorum_authority":"NONE","admission":"DENY",
 "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  p=pathlib.Path(sys.argv[5]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_312_FROZEN_MINORITY_CONTINUITY_HOLD")
