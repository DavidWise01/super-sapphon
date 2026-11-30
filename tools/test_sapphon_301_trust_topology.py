#!/usr/bin/env python3
"""SAPPHON-301 topology and coordinated rewrite simulation.
All evidence is synthetic and source-owned. Not external trust qualification.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b301 b300 b299 b298 [report]")
B301,B300,B299,B298=[pathlib.Path(v).resolve() for v in sys.argv[1:5]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=20)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def history(entries):
 prev="0"*64;out=b""
 for n,(cust,nonce,proof,key) in enumerate(entries,1):
  body=f"SAPPHON298|1|{n}|{cust}|{nonce}|{proof}|{sha((cust+nonce).encode())}|{sha((cust+proof).encode())}|{key}|{prev}"
  row=(body+"|"+sha(body.encode())+"\n").encode()
  out+=row;prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon301-") as d:
 root=pathlib.Path(d)
 archives=[]
 for slot in "ABC":
  p=root/("archive"+slot);p.mkdir();anchor=root/(slot+".anchor")
  archives.append((p,anchor))
 manifest=root/"topology.manifest"
 def enroll(domains,controllers,keys):
  body="".join(f"SAPPHON301|1|{letter}|{domain}|{controller}|{key}|enrollment=SOURCE_OWNED\n" for letter,domain,controller,key in zip("ABC",domains,controllers,keys))
  manifest.write_text(body+f"MANIFEST_SHA256|{sha(body.encode())}\n")
 def set_all(entries):
  b=history(entries)
  for p,a in archives:
   (p/"signed-challenges.log").write_bytes(b)
   a.write_text(run(B298,"capture",p,"stdout").stdout)
 def assess(expected):
  r=run(B301,"assess",B300,B299,B298,manifest,*[p for pair in archives for p in pair]).stdout
  assert "topology="+expected in r,r
  assert "independent_witnesses=0" in r and "quorum_authority=NONE" in r
  assert "admission=DENY" in r and "recovery_authorized=false" in r
  assert "coordinated_rewrite_detection=UNPROVEN" in r,r
  return r
 original=[("origin","1"*64,"a"*64,"b"*64)]
 rewritten=[("forged","9"*64,"f"*64,"e"*64)]
 set_all(original)
 enroll(["siteA","siteB","siteC"],["shared","shared","shared"],["a"*64,"b"*64,"c"*64])
 assert "all_same_history=true" in assess("SHARED_CONTROLLER_NO_QUORUM_HOLD")
 # A single controller rewrites all 3 complete logs and local detached anchors.
 # Structural hashes now agree. The topology still proves NO independence,
 # and the original history is NOT recoverable from these compromised files.
 set_all(rewritten)
 result=assess("SHARED_CONTROLLER_NO_QUORUM_HOLD")
 assert "all_same_history=true" in result
 enroll(["siteA","siteB","siteC"],["one","two","three"],["a"*64,"b"*64,"c"*64])
 assert "THREE_UNVERIFIED_CONTROLLER_CLAIMS_NO_QUORUM_HOLD" in assess("THREE_UNVERIFIED_CONTROLLER_CLAIMS_NO_QUORUM_HOLD")
 enroll(["siteA","siteB","siteC"],["one","two","three"],["a"*64,"a"*64,"c"*64])
 assess("IDENTITY_OR_KEY_COLLISION_NO_QUORUM_HOLD")
 enroll(["siteA","siteB","siteC"],["one","two","one"],["a"*64,"b"*64,"c"*64])
 assess("CONTROLLER_COLLISION_NO_QUORUM_HOLD")
 # Tampering record body without updating its digest must fail closed.
 valid=manifest.read_text()
 manifest.write_text(valid.replace("siteA","siteZ",1))
 assert "MANIFEST_DIGEST_MISMATCH_HOLD" in run(B301,"assess",B300,B299,B298,manifest,*[p for pair in archives for p in pair],ok=False).stderr
 # A retained detached head resists rollback of only the archive, not both.
 manifest.write_text(valid)
 (archives[0][0]/"signed-challenges.log").write_bytes(history(original))
 assert "NATIVE300_RECONCILIATION_REJECTED_HOLD" in run(B301,"assess",B300,B299,B298,manifest,*[p for pair in archives for p in pair],ok=False).stderr
 report={"schema":"sapphon-301-source-owned-topology-v1","three_same_controller_rejected":True,
 "fully_rewritten_all_three_consistent_structural_histories":True,
 "coordinated_rewrite_detected_by_hashes":False,"coordinated_rewrite_independence_denied":True,
 "different_claimed_controllers_not_trusted":True,"duplicate_key_rejected_for_quorum":True,
 "manifest_self_hash_tamper_rejected":True,"detached_anchor_survives_partial_rollback":True,
 "real_external_custodian_enrollment":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  output=pathlib.Path(sys.argv[5]);output.parent.mkdir(parents=True,exist_ok=True)
  output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_301_SOURCE_OWNED_COORDINATED_REWRITE_NO_QUORUM_HOLD")
