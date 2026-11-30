#!/usr/bin/env python3
"""SAPPHON-300: three source-owned SAPPHON-298 histories, pairwise native qualification."""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<4:raise SystemExit("usage test.py b300 b299 b298 [evidence]")
B300,B299,B298=[pathlib.Path(x).resolve() for x in sys.argv[1:4]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def build(entries):
 prev="0"*64;lines=[]
 for i,(custodian,nonce,proof,enrollment) in enumerate(entries,1):
  base=f"SAPPHON298|1|{i}|{custodian}|{nonce}|{proof}|{sha((custodian+nonce).encode())}|{sha((custodian+proof).encode())}|{enrollment}|{prev}"
  line=(base+"|"+sha(base.encode())+"\n").encode()
  lines.append(line);prev=line.decode().strip().split("|")[-1]
 return b"".join(lines)
with tempfile.TemporaryDirectory(prefix="sapphon300-") as t:
 root=pathlib.Path(t)
 folders=[]
 for tag in "ABC":
  folder=root/("archive"+tag);folder.mkdir()
  anchor=root/("archive"+tag+".anchor")
  folders.append((folder,anchor))
 initial=[("custodianA","1"*64,"a"*64,"b"*64)]
 one=initial+[("custodianA","2"*64,"c"*64,"b"*64)]
 two=initial+[("custodianB","2"*64,"d"*64,"e"*64)]
 three=initial+[("custodianC","2"*64,"f"*64,"e"*64)]
 def set_archive(i,entries):
  folder,anchor=folders[i]
  (folder/"signed-challenges.log").write_bytes(build(entries))
  anchor.write_text(run(B298,"capture",folder,"stdout").stdout)
 def reconcile(expected,ab=None,ac=None,bc=None):
  prior=[(f/"signed-challenges.log").read_bytes() for f,a in folders]
  out=run(B300,"reconcile",B299,B298,*[x for pair in folders for x in pair]).stdout
  assert "classification="+expected in out,out
  for label,kind in [("ab",ab),("ac",ac),("bc",bc)]:
   if kind:assert label+"="+kind in out,out
  assert "independent_witnesses=0" in out and "quorum_authority=NONE" in out
  assert "winner=NONE" in out and "recovery_authorized=false" in out
  assert prior==[(f/"signed-challenges.log").read_bytes() for f,a in folders]
  return out
 for i in range(3):set_archive(i,initial)
 reconcile("THREE_IDENTICAL_SOURCE_OWNED_HOLD")
 set_archive(0,one);set_archive(1,one);set_archive(2,two)
 reconcile("A_B_AGREE_C_UNSELECTED_HOLD","IDENTICAL_SOURCE_OWNED_HOLD","DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD","DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD")
 set_archive(0,one);set_archive(1,two);set_archive(2,one)
 reconcile("A_C_AGREE_B_UNSELECTED_HOLD")
 set_archive(0,two);set_archive(1,one);set_archive(2,one)
 reconcile("B_C_AGREE_A_UNSELECTED_HOLD")
 set_archive(0,one);set_archive(1,two);set_archive(2,three)
 out=reconcile("THREE_MUTUALLY_DIVERGENT_HOLD")
 assert "cross_pair_repeated_nonce_observations=3" in out,out
 set_archive(0,initial);set_archive(1,one);set_archive(2,two)
 reconcile("THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD","A_PREFIX_OF_B_HOLD","A_PREFIX_OF_B_HOLD","DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD")
 # Restore a legitimate historical prefix after capturing a later anchor.
 set_archive(0,one)
 old=folders[0][1].read_bytes()
 (folders[0][0]/"signed-challenges.log").write_bytes(build(initial))
 assert "PAIR_AUDIT_OR_ANCHOR_REJECTED_HOLD" in run(B300,"reconcile",B299,B298,*[x for pair in folders for x in pair],ok=False).stderr
 assert old==folders[0][1].read_bytes(),"detached anchor must survive rollback"
 set_archive(0,one)
 altered=root/"bad.anchor";altered.write_text(folders[1][1].read_text().replace("rows=2","rows=3"))
 paths=[x for pair in folders for x in pair];paths[3]=altered
 assert "PAIR_AUDIT_OR_ANCHOR_REJECTED_HOLD" in run(B300,"reconcile",B299,B298,*paths,ok=False).stderr
 # Break the row chain. Native SAPPHON-298 must fail prior to any agreement.
 f=folders[2][0]/"signed-challenges.log"
 f.write_bytes(f.read_bytes().replace(b"custodianB",b"custodianZ",1))
 assert "PAIR_AUDIT_OR_ANCHOR_REJECTED_HOLD" in run(B300,"reconcile",B299,B298,*[x for pair in folders for x in pair],ok=False).stderr
 evidence={"schema":"sapphon-300-three-archive-structural-v1",
 "three_identical":True,"three_two_match_orientations":True,
 "three_divergent":True,"three_way_prefix":True,
 "pairwise_nonce_reuse_observed":True,"rollback_against_retained_anchor_rejected":True,
 "tampered_anchor_rejected":True,"corrupt_ancestry_rejected":True,
 "native_299_and_298_requalified":True,
 "fresh_signatures_in_this_test":False,"independent_custody_authenticated":False,
 "independent_witnesses":0,"quorum_authority":"NONE",
 "winner":"NONE","admission":"DENY","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>4:
  d=pathlib.Path(sys.argv[4]);d.parent.mkdir(parents=True,exist_ok=True)
  d.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_300_THREE_SOURCE_OWNED_ARCHIVES_NO_QUORUM_HOLD")
