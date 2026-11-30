#!/usr/bin/env python3
"""SAPPHON-310 — three detached checkpoint claims and source-owned no-quorum tests."""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b310 b309 b308 b307 [evidence]")
B310,B309,B308,B307=[pathlib.Path(v).resolve() for v in sys.argv[1:5]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(entries):
 prev="0"*64;out=b""
 for n,(nonce,pair) in enumerate(entries,1):
  f=["SAPPHON307","1",str(n),nonce,pair]+[sha(f"{n}-{i}".encode()) for i in range(8)]+[prev]
  s="|".join(f);out+=(s+"|"+sha(s.encode())+"\n").encode();prev=sha(s.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon310-") as temp:
 root=pathlib.Path(temp);archive=root/"receipts";archive.mkdir()
 entries=[("a"*64,"1"*64),("b"*64,"2"*64),("c"*64,"3"*64)]
 def setlog(es):(archive/"custody-pairs.log").write_bytes(ledger(es))
 def tip(label):
  path=root/(label+".tip")
  path.write_text(run(B307,"capture",archive,"stdout").stdout);return path
 def cp(label,tip_path,nonce):
  path=root/(label+".checkpoint")
  path.write_text(run(B308,"capture",B307,archive,tip_path,nonce,"stdout").stdout);return path
 def ref(label,slot,checkpoint):
  path=root/(label+".ref")
  path.write_text(run(B309,"reference",slot,checkpoint,"stdout").stdout);return path
 def triangulate(A,B,C,tip_path,ok=True):
  ca,ra=A[0],A[1]
  cb,rba,rbb=B[0],B[1],B[2]
  cc,rbc=C[0],C[1]
  return run(B310,"triangulate",B309,B308,B307,archive,tip_path,ca,ra,cb,rba,rbb,cc,rbc,ok=ok)
 nonce="9"*64
 setlog(entries[:1]);tip1=tip("tip1");c1=cp("c1",tip1,nonce)
 setlog(entries[:2]);tip2=tip("tip2");c2=cp("c2",tip2,nonce)
 setlog(entries);tip3=tip("tip3");c3=cp("c3",tip3,nonce)
 def A(c,label):return (c,ref(label+"A","A",c))
 def B(c,label):return (c,ref(label+"A","A",c),ref(label+"B","B",c))
 def C(c,label):return (c,ref(label+"B","B",c))
 same=triangulate(A(c1,"same"),B(c1,"sameb"),C(c1,"samec"),tip3).stdout
 assert "THREE_MATCHED_CHECKPOINTS_HOLD" in same
 assert "matching_pairs=3" in same
 two=triangulate(A(c1,"two"),B(c1,"twob"),C(c2,"twoc"),tip3).stdout
 assert "TWO_MATCHED_ONE_DISTINCT_NO_QUORUM_HOLD" in two
 assert "matching_pairs=1" in two and "independent_witnesses=0" in two
 distinct=triangulate(A(c1,"dist"),B(c2,"distb"),C(c3,"distc"),tip3).stdout
 assert "THREE_DISTINCT_CHECKPOINT_PREFIXES_HOLD" in distinct
 assert "matching_pairs=0" in distinct
 cp_other=cp("other-challenge",tip3,"8"*64)
 challenge=triangulate(A(c1,"chall"),B(c1,"challb"),C(cp_other,"challc"),tip3).stdout
 assert "THREE_SESSION_CHALLENGE_DISAGREEMENT_HOLD" in challenge
 assert "quorum_authority=NONE" in challenge and "winner=NONE" in challenge
 # Reference swap and mismatch fail before any consensus claim.
 bad=root/"bad.ref";bad.write_text(ref("bad-source","B",c3).read_text().replace("checkpoint_sha256=","checkpoint_invalid=",1))
 bad_C=(c3,bad)
 assert "NATIVE309_REFERENCE_OR_ANCESTRY_REJECTED_HOLD" in triangulate(A(c1,"badA"),B(c2,"badB"),bad_C,tip3,ok=False).stderr
 # Rollback with retained later reference fails even with valid structural prefix.
 setlog(entries[:1])
 assert "NATIVE309_REFERENCE_OR_ANCESTRY_REJECTED_HOLD" in triangulate(A(c1,"rollA"),B(c2,"rollB"),C(c3,"rollC"),tip1,ok=False).stderr
 # Full rewrite can satisfy three newly self-hashed refs; it never authenticates an external witness.
 setlog([("f"*64,"e"*64)]);forge_tip=tip("forge-tip");forge_cp=cp("forge",forge_tip,nonce)
 forged=triangulate(A(forge_cp,"forgeA"),B(forge_cp,"forgeB"),C(forge_cp,"forgeC"),forge_tip).stdout
 assert "THREE_MATCHED_CHECKPOINTS_HOLD" in forged and "independent_witnesses=0" in forged
 assert "NATIVE309_REFERENCE_OR_ANCESTRY_REJECTED_HOLD" in triangulate(A(c1,"oldA"),B(c2,"oldB"),C(c3,"oldC"),forge_tip,ok=False).stderr
 evidence={"schema":"sapphon-310-three-source-owned-checkpoints-v1",
 "three_identical":True,"two_identical_minority_retained":True,
 "three_distinct_prefixes":True,"challenge_disagreement_retained":True,
 "mismatched_reference_rejected":True,"rollback_below_retained_checkpoint_rejected":True,
 "coordinated_all_local_history_and_reference_rewrite_not_detected":True,
 "native_309_three_pair_revalidation":True,"new_ed25519_signatures_tested":False,
 "independently_authenticated_custody":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  out=pathlib.Path(sys.argv[5]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_310_THREE_CHECKPOINTS_NO_INDEPENDENT_QUORUM_HOLD")
