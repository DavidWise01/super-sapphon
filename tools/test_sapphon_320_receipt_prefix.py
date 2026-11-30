#!/usr/bin/env python3
"""SAPPHON-320: actual native319 structural audit with frozen receipt-history prefixes.
SHA-256-valid synthetic rows DO NOT represent fresh Ed25519 signature verification.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py b320 b319 [evidence]")
B320,B319=[pathlib.Path(x).resolve() for x in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(challenges,variant="original"):
 prev="0"*64;result=b""
 for n,nonce in enumerate(challenges,1):
  # Canonical source-owned SAPPHON319 row; 8 SHA256 fields after challenge.
  fields=["SAPPHON319","1",str(n),nonce]
  fields.extend(sha(f"{variant}-{n}-{k}".encode()) for k in range(7))
  fields.append(prev)
  body="|".join(fields);digest=sha(body.encode())
  result+=(body+"|"+digest+"\n").encode();prev=digest
 return result
with tempfile.TemporaryDirectory(prefix="sapphon320-") as temp:
 root=pathlib.Path(temp);archive=root/"receipt-archive";archive.mkdir()
 log=archive/"custody-receipt-pairs.log"
 challenge="f"*64
 nonces=["a"*64,"b"*64,"c"*64]
 def install(seq,tag="original",path=log):
  path.write_bytes(ledger(seq,tag))
 def tip(reg,label):
  p=root/(label+".anchor")
  p.write_text(run(B319,"capture",reg,"stdout").stdout)
  return p
 def checkpoint(reg,anchor,label,nonce=challenge):
  p=root/(label+".checkpoint")
  p.write_text(run(B320,"capture",B319,reg,anchor,nonce,"stdout").stdout)
  return p
 def verify(cp,reg,anchor,nonce=challenge,ok=True):
  return run(B320,"verify",cp,B319,reg,anchor,nonce,ok=ok)
 install(nonces[:1]);t1=tip(archive,"first");cp1=checkpoint(archive,t1,"first")
 first=verify(cp1,archive,t1).stdout
 assert "EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD" in first and "checkpoint_rows=1" in first
 assert "independent_witnesses=0" in first and "recovery_authorized=false" in first
 install(nonces[:2]);t2=tip(archive,"second")
 extension=verify(cp1,archive,t2).stdout
 assert "APPEND_ONLY_RECEIPT_EXTENSION_HOLD" in extension and "suffix_rows=1" in extension
 cp2=checkpoint(archive,t2,"second")
 assert "EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD" in verify(cp2,archive,t2).stdout
 install(nonces);t3=tip(archive,"third")
 assert "APPEND_ONLY_RECEIPT_EXTENSION_HOLD" in verify(cp1,archive,t3).stdout
 assert "APPEND_ONLY_RECEIPT_EXTENSION_HOLD" in verify(cp2,archive,t3).stdout
 assert "SESSION_CHALLENGE_MISMATCH_HOLD" in verify(cp2,archive,t3,nonce="e"*64,ok=False).stderr
 # A previous exact anchored snapshot rejects a source-owned rollback.
 install(nonces[:1]);stale=tip(archive,"rollback")
 assert "ROLLBACK_BELOW_FROZEN_RECEIPT_HIGHWATER_HOLD" in verify(cp2,archive,stale,ok=False).stderr
 assert "NATIVE319_readback_REJECTED_HOLD" in verify(cp2,archive,t3,ok=False).stderr
 install(nonces);restored=tip(archive,"restored")
 assert "APPEND_ONLY_RECEIPT_EXTENSION_HOLD" in verify(cp2,archive,restored).stdout
 # Same row count and challenge order, but changed receipts: historical hash conflict.
 install(nonces,tag="resigned")
 changed_tip=tip(archive,"resigned")
 assert "HISTORICAL_RECEIPT_PREFIX_CONFLICT_HOLD" in verify(cp2,archive,changed_tip,ok=False).stderr
 # Earlier challenge replay/rewrite is separately identified before hash conflict.
 install(["d"*64]+nonces[1:],"resigned")
 replaced_nonce_tip=tip(archive,"changed-nonce")
 assert "HISTORICAL_CHALLENGE_ANCESTRY_MISMATCH_HOLD" in verify(cp1,archive,replaced_nonce_tip,ok=False).stderr
 # A malformed archive is rejected by native SAPPHON319, not accepted as evidence.
 log.write_bytes(b"bad-row\n")
 assert "NATIVE319_audit_REJECTED_HOLD" in verify(cp1,archive,replaced_nonce_tip,ok=False).stderr
 # A complete rewrite and re-freeze is internally consistent but non-authoritative.
 install(["9"*64,"8"*64],tag="coordinated-rewrite")
 rewritten_tip=tip(archive,"coordinated")
 assert "HISTORICAL_RECEIPT_PREFIX_CONFLICT_HOLD" in verify(cp2,archive,rewritten_tip,ok=False).stderr or "HISTORICAL_CHALLENGE_ANCESTRY_MISMATCH_HOLD" in verify(cp2,archive,rewritten_tip,ok=False).stderr
 rewritten_cp=checkpoint(archive,rewritten_tip,"coordinated")
 forged=verify(rewritten_cp,archive,rewritten_tip).stdout
 assert "EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD" in forged
 assert "independent_witnesses=0" in forged and "decision=HOLD" in forged
 # Checkpoint tampering without updating its own hash fails.
 damaged=root/"damaged.checkpoint"
 damaged.write_text(cp2.read_text().replace("prefix_sha256=","altered_prefix=",1))
 assert "CHECKPOINT_FIELD_LABEL_HOLD" in verify(damaged,archive,rewritten_tip,ok=False).stderr
 evidence={
  "schema":"sapphon-320-receipt-prefix-v1",
  "native319_audited_hash_chain":True,
  "historical_prefix_exact":True,"append_only_extension":True,
  "session_nonce_mismatch_rejected":True,"rollback_detected":True,
  "stale_detached_current_tip_rejected":True,
  "re_signed_historical_receipt_hash_conflict_detected":True,
  "historical_challenge_substitution_detected":True,
  "malformed_archive_rejected":True,
  "full_archive_plus_all_local_references_replacement_escapes_detection":True,
  "fresh_ed25519_signatures_in_regression":False,
  "independently_authenticated_custody":False,"independent_witnesses":0,
  "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
  "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  out=pathlib.Path(sys.argv[3]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_320_FROZEN_RECEIPT_PREFIX_HOLD")
