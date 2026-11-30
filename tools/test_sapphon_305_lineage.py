#!/usr/bin/env python3
"""SAPPHON-305 — native issuance lineage, detached prefix, rollback and full-controller rewrite.
All pins, archives, registries and controller identities are synthetic and source-owned.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<3:raise SystemExit("usage test.py b305 b304 [evidence]")
B305,B304=[pathlib.Path(v).resolve() for v in sys.argv[1:3]]
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
with tempfile.TemporaryDirectory(prefix="sapphon305-") as tmp:
 root=pathlib.Path(tmp)
 registry=root/"issuance";registry.mkdir()
 pin=root/"pin.txt";pin.write_text("SOURCE_OWNED|no-independent-custody\n")
 nonce_a="a"*64;nonce_b="b"*64;challenge="c"*64
 def issue(d,controller,nonce):return run(B304,"issue",d,pin,controller,nonce).stdout
 def tip(d,name):
  a=root/name;a.write_text(run(B304,"capture",d,"stdout").stdout);return a
 def capture(d,anchor,name):
  c=root/name;c.write_text(run(B305,"capture",B304,d,anchor,challenge,"stdout").stdout);return c
 def check(c,d,a,nonce=challenge,ok=True):
  return run(B305,"verify",c,B304,d,a,nonce,ok=ok)
 assert "CHALLENGE_ISSUED_SOURCE_OWNED" in issue(registry,"controllerA",nonce_a)
 first=(registry/"challenges.log").read_bytes()
 anchor1=tip(registry,"first-tip.anchor")
 cp1=capture(registry,anchor1,"first.checkpoint")
 assert "EXACT_PINNED_ISSUANCE_HOLD" in check(cp1,registry,anchor1).stdout
 assert "CHALLENGE_CHALLENGE" not in check(cp1,registry,anchor1).stdout
 assert "CHALLENGE_ISSUED_SOURCE_OWNED" in issue(registry,"controllerA",nonce_b)
 extended=(registry/"challenges.log").read_bytes()
 anchor2=tip(registry,"second-tip.anchor")
 cp2=capture(registry,anchor2,"second.checkpoint")
 assert "VALID_APPEND_ONLY_EXTENSION_HOLD" in check(cp1,registry,anchor2).stdout
 assert "EXACT_PINNED_ISSUANCE_HOLD" in check(cp2,registry,anchor2).stdout
 assert "CHECKPOINT_CHALLENGE_REPLAY_OR_MISMATCH_HOLD" in check(cp1,registry,anchor2,"d"*64,ok=False).stderr
 # Remove latter issuance and use older valid detached tip: prefix CP1 passes; CP2 denies.
 (registry/"challenges.log").write_bytes(first)
 assert "EXACT_PINNED_ISSUANCE_HOLD" in check(cp1,registry,anchor1).stdout
 assert "ISSUANCE_ROLLBACK_BELOW_PINNED_HIGHWATER_HOLD" in check(cp2,registry,anchor1,ok=False).stderr
 assert "NATIVE304_readback_REJECTED_HOLD" in check(cp1,registry,anchor2,ok=False).stderr
 # Restore valid extended history.
 (registry/"challenges.log").write_bytes(extended)
 assert "VALID_APPEND_ONLY_EXTENSION_HOLD" in check(cp1,registry,anchor2).stdout
 # Controller rewrites the source-owned issuance register and all local tip anchors.
 attacker=root/"attacker-reg";attacker.mkdir()
 issue(attacker,"controllerB","f"*64)
 rewritten=(attacker/"challenges.log").read_bytes()
 (registry/"challenges.log").write_bytes(rewritten)
 replaced_anchor=tip(registry,"replacement-tip.anchor")
 assert "ISSUANCE_ANCESTRY_SUBSTITUTION_HOLD" in check(cp1,registry,replaced_anchor,ok=False).stderr
 assert "NATIVE304_readback_REJECTED_HOLD" in check(cp1,registry,anchor1,ok=False).stderr
 # If checkpoint ALSO controlled and replaced, entire forged local ancestry passes.
 cp_forged=capture(registry,replaced_anchor,"replacement.checkpoint")
 assert "EXACT_PINNED_ISSUANCE_HOLD" in check(cp_forged,registry,replaced_anchor).stdout
 # Tampering with checkpoint while retaining self-digest fails closed.
 modified=root/"modified-checkpoint"
 modified.write_text(cp1.read_text().replace("rows=1","rows=2"))
 assert "CHECKPOINT_DIGEST_MISMATCH_HOLD" in check(modified,registry,replaced_anchor,ok=False).stderr
 # Restore original exact valid prefix.
 (registry/"challenges.log").write_bytes(first)
 assert "EXACT_PINNED_ISSUANCE_HOLD" in check(cp1,registry,anchor1).stdout
 evidence={"schema":"sapphon-305-detached-issuance-lineage-v1",
 "native_304_issue_and_audit":True,"exact_checkpoint_verified":True,
 "valid_append_only_extension":True,"challenge_mismatch_rejected":True,
 "rollback_below_checkpoint_rejected":True,"stale_tip_anchor_rejected":True,
 "substituted_historical_prefix_rejected":True,"tampered_checkpoint_rejected":True,
 "full_controller_checkpoint_replacement_is_undetectable_locally":True,
 "authenticated_external_pin":False,"authenticated_independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>3:
  p=pathlib.Path(sys.argv[3]);p.parent.mkdir(parents=True,exist_ok=True)
  p.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_305_DETACHED_ISSUANCE_LINEAGE_HOLD")
