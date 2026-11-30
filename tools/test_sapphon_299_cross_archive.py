#!/usr/bin/env python3
"""SAPPHON-299 archived ancestry comparison. Structural replay over SAPPHON-298 rows.
These are synthetic structural fixtures, NOT fresh Ed25519 or external custody proofs.
SAPPHON-298 already qualifies signature-bearing append on its own successful CI.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py bin299 bin298 [report]")
B299=pathlib.Path(sys.argv[1]).resolve();B298=pathlib.Path(sys.argv[2]).resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=20)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def row(n,who,nonce,proof,enroll,prior):
 body=f"SAPPHON298|1|{n}|{who}|{nonce}|{proof}|{sha((who+nonce).encode())}|{sha((who+proof).encode())}|{enroll}|{prior}"
 return (body+"|"+sha(body.encode())+"\n").encode()
def make_lines(entries):
 prev="0"*64;out=[]
 for i,(who,nonce,proof,enroll) in enumerate(entries,1):
  line=row(i,who,nonce,proof,enroll,prev);out.append(line)
  prev=line.decode().strip().split("|")[-1]
 return out
def archive(root,name,lines):
 d=root/name;d.mkdir()
 (d/"signed-challenges.log").write_bytes(b"".join(lines))
 a=root/(name+".anchor");a.write_text(run(B298,"capture",d,"stdout").stdout)
 return d,a
def rebuild(d,a,lines):
 (d/"signed-challenges.log").write_bytes(b"".join(lines))
 a.write_text(run(B298,"capture",d,"stdout").stdout)
with tempfile.TemporaryDirectory(prefix="sapphon299-") as tmp:
 root=pathlib.Path(tmp)
 base=[("custodianA","1"*64,"a"*64,"b"*64)]
 common=make_lines(base)
 first=make_lines(base+[("custodianA","2"*64,"c"*64,"b"*64)])
 other=make_lines(base+[("custodianB","2"*64,"d"*64,"e"*64)])
 a,aa=archive(root,"archiveA",common)
 b,bb=archive(root,"archiveB",common)
 def compare(expected,common_count,sa,sb,reuses=None):
  old_a=(a/"signed-challenges.log").read_bytes()
  old_b=(b/"signed-challenges.log").read_bytes()
  out=run(B299,"compare",B298,a,aa,b,bb).stdout
  assert f"classification={expected}" in out,out
  assert f"common_prefix_rows={common_count}" in out,out
  assert f"suffix_a={sa}" in out and f"suffix_b={sb}" in out,out
  assert "winner=NONE" in out and "independent_witnesses=0" in out and "recovery_authorized=false" in out
  if reuses is not None:assert f"cross_suffix_reused_challenges={reuses}" in out,out
  assert (a/"signed-challenges.log").read_bytes()==old_a
  assert (b/"signed-challenges.log").read_bytes()==old_b
  return out
 compare("IDENTICAL_SOURCE_OWNED_HOLD",1,0,0)
 rebuild(a,aa,first)
 compare("B_PREFIX_OF_A_HOLD",1,1,0)
 rebuild(a,aa,common);rebuild(b,bb,other)
 compare("A_PREFIX_OF_B_HOLD",1,0,1)
 rebuild(a,aa,first)
 out=compare("DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD",1,1,1,1)
 assert "cross_suffix_conflicting_proofs=0" in out
 last_anchor=root/"last-good.anchor";last_anchor.write_bytes(aa.read_bytes())
 # A rollback to a previously valid prefix cannot satisfy the separately retained later anchor.
 (a/"signed-challenges.log").write_bytes(b"".join(common))
 assert "NATIVE298_readback_REJECTED_HOLD" in run(B299,"compare",B298,a,last_anchor,b,bb,ok=False).stderr
 # Restore good prefix and its exact corresponding anchor, classification remains unresolved.
 rebuild(a,aa,common)
 compare("A_PREFIX_OF_B_HOLD",1,0,1)
 broken=root/"broken.anchor";broken.write_text(bb.read_text().replace("rows=2","rows=3"))
 assert "NATIVE298_readback_REJECTED_HOLD" in run(B299,"compare",B298,a,aa,b,broken,ok=False).stderr
 missing=root/"missing.anchor"
 assert "NATIVE298_readback_REJECTED_HOLD" in run(B299,"compare",B298,a,aa,b,missing,ok=False).stderr
 # Corrupt a digest: source-owned SHA-256 ancestry fails, independent of detached anchor.
 (b/"signed-challenges.log").write_bytes((b/"signed-challenges.log").read_bytes().replace(b"custodianB",b"custodianX",1))
 assert "NATIVE298_audit_REJECTED_HOLD" in run(B299,"compare",B298,a,aa,b,bb,ok=False).stderr
 evidence={"schema":"sapphon-299-cross-archive-structural-v1",
 "identical_histories":True,"prefix_both_directions":True,"divergent_suffixes_retained":True,
 "cross_suffix_challenge_reuse":True,"retained_anchor_rollback_rejected":True,
 "altered_anchor_rejected":True,"missing_anchor_rejected":True,"corrupt_ancestry_rejected":True,
 "native_298_audited":True,"fresh_cryptographic_signatures_in_this_test":False,
 "independent_custody_authenticated":False,"independent_witnesses":0,"admission":"DENY",
 "winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  path=pathlib.Path(sys.argv[3]);path.parent.mkdir(parents=True,exist_ok=True)
  path.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_299_STRUCTURAL_ANCHORED_RECONCILIATION_HOLD")
