#!/usr/bin/env python3
"""SAPPHON-308: exact receipt ancestry, detached highwater, rollback and full source-owned replacement.
Synthetic structural SAPPHON-307 rows, not newly signed receipts or authenticated external custody.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py b308 b307 [evidence]")
B308,B307=(pathlib.Path(x).resolve() for x in sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(entries):
 prev="0"*64;out=b""
 for n,(challenge,pair) in enumerate(entries,1):
  fields=[ "SAPPHON307","1",str(n),challenge,pair]
  fields += [sha(f"{n}-{k}".encode()) for k in range(8)]
  fields += [prev]
  body="|".join(fields)
  line=(body+"|"+sha(body.encode())+"\n").encode()
  out+=line;prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon308-") as td:
 root=pathlib.Path(td);d=root/"receipt-archive";d.mkdir()
 nonce="c"*64
 entries_a=[("a"*64,"b"*64)]
 entries_b=entries_a+[("d"*64,"e"*64)]
 entries_rewrite=[("f"*64,"1"*64)]
 def set_log(entries): (d/"custody-pairs.log").write_bytes(ledger(entries))
 def tip(label):
  p=root/(label+".tip")
  p.write_text(run(B307,"capture",d,"stdout").stdout)
  return p
 def cp(label,a):
  p=root/(label+".checkpoint")
  p.write_text(run(B308,"capture",B307,d,a,nonce,"stdout").stdout)
  return p
 def verify(c,a,nonce_override=nonce,ok=True):
  return run(B308,"verify",c,B307,d,a,nonce_override,ok=ok)
 set_log(entries_a);a1=tip("first");cp1=cp("first",a1)
 assert "EXACT_SOURCE_OWNED_PREFIX_HOLD" in verify(cp1,a1).stdout
 set_log(entries_b);a2=tip("later");cp2=cp("later",a2)
 ext=verify(cp1,a2).stdout
 assert "APPEND_ONLY_EXTENSION_HOLD" in ext and "suffix_rows=1" in ext
 assert "EXACT_SOURCE_OWNED_PREFIX_HOLD" in verify(cp2,a2).stdout
 assert "CHALLENGE_MISMATCH_HOLD" in verify(cp1,a2,"0"*64,ok=False).stderr
 # Valid old prefix, with surviving newer highwater: native 307 must reject stale tip.
 set_log(entries_a)
 assert "NATIVE307_readback_REJECTED_HOLD" in verify(cp1,a2,ok=False).stderr
 assert "ROLLBACK_BELOW_RECEIPT_HIGHWATER_HOLD" in verify(cp2,a1,ok=False).stderr
 assert "EXACT_SOURCE_OWNED_PREFIX_HOLD" in verify(cp1,a1).stdout
 # Hostile replacement of the ancestor with newly hashed local records.
 set_log(entries_rewrite);fraud_tip=tip("fraud")
 assert "RECEIPT_ANCESTRY_SUBSTITUTION_HOLD" in verify(cp1,fraud_tip,ok=False).stderr
 assert "NATIVE307_readback_REJECTED_HOLD" in verify(cp1,a1,ok=False).stderr
 # Same-controller replacement of both ledger and purported outside checkpoint escapes detection.
 fraud_cp=cp("fraud",fraud_tip)
 assert "EXACT_SOURCE_OWNED_PREFIX_HOLD" in verify(fraud_cp,fraud_tip).stdout
 # Any byte modification of the original self-hashed checkpoint is rejected.
 altered=root/"altered.checkpoint"
 altered.write_text(cp1.read_text().replace("rows=1","rows=2",1))
 assert "CHECKPOINT_DIGEST_MISMATCH_HOLD" in verify(altered,fraud_tip,ok=False).stderr
 truncated=root/"truncated.checkpoint";truncated.write_bytes(cp1.read_bytes()[:-1])
 assert "CHECKPOINT_LINES_HOLD" in verify(truncated,fraud_tip,ok=False).stderr
 # Original lineages remain byte-recoverable if the outside-scope reference survives.
 set_log(entries_b)
 assert "APPEND_ONLY_EXTENSION_HOLD" in verify(cp1,a2).stdout
 assert "EXACT_SOURCE_OWNED_PREFIX_HOLD" in verify(cp2,a2).stdout
 report={"schema":"sapphon-308-receipt-prefix-v1",
 "native_307_chain_audited":True,"exact_prefix":True,"valid_append_only_extension":True,
 "nonce_mismatch_rejected":True,"rollback_below_pinned_head_rejected":True,
 "stale_current_tip_rejected":True,"substituted_ancestry_rejected":True,
 "tampered_checkpoint_rejected":True,"truncated_checkpoint_rejected":True,
 "coordinated_replacement_of_history_and_pin_escapes_local_detection":True,
 "new_ed25519_receipts_in_this_test":False,
 "independent_custody_authenticated":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  out=pathlib.Path(sys.argv[3]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print("SAPPHON_308_RECEIPT_PREFIX_REVALIDATION_HOLD")
