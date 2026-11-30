#!/usr/bin/env python3
"""SAPPHON-302: compare a stable, separately retained pin to three fully rewritten archives.
The simulated 'external' pin is a local test file excluded from attacker rewrite scope.
No independent external custody is established.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<5:raise SystemExit("usage b302 b300 b299 b298 [evidence]")
B302,B300,B299,B298=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def history(entries):
 prev="0"*64;out=b""
 for n,(who,nonce,proof,enrolled) in enumerate(entries,1):
  body=f"SAPPHON298|1|{n}|{who}|{nonce}|{proof}|{sha((who+nonce).encode())}|{sha((who+proof).encode())}|{enrolled}|{prev}"
  out+=(body+"|"+sha(body.encode())+"\n").encode();prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon302-") as t:
 root=pathlib.Path(t)
 files=[]
 for letter in "ABC":
  archive=root/("archive"+letter);archive.mkdir();anchor=root/(letter+".anchor")
  files.extend([archive,anchor])
 nonce="1"*64
 original=[("custodianA","a"*64,"b"*64,"c"*64)]
 altered=[("custodianA","f"*64,"e"*64,"d"*64)]
 def install(entries):
  raw=history(entries)
  for i in (0,2,4):
   archive,anchor=files[i:i+2]
   (archive/"signed-challenges.log").write_bytes(raw)
   anchor.write_text(run(B298,"capture",archive,"stdout").stdout)
 def capture(challenge):
  return run(B302,"capture",B300,B299,B298,*files,challenge,"stdout").stdout
 def verify(pin,challenge=nonce,ok=True):
  return run(B302,"verify",pin,B300,B299,B298,*files,challenge,ok=ok)
 install(original)
 pin=root/"outside_rewrite_scope.pin"
 pin.write_text(capture(nonce))
 assert "EXACT_CALLER_PINNED_HIGHWATER" in verify(pin).stdout
 old=pin.read_bytes()
 # Three archives and *every* per-archive detached anchor are rewritten as a unit.
 install(altered)
 # Existing structural cross-checkers still see 3-way agreement.
 structural=run(B300,"reconcile",B299,B298,*files).stdout
 assert "THREE_IDENTICAL_SOURCE_OWNED_HOLD" in structural
 mismatch=verify(pin,ok=False)
 assert "COORDINATED_REWRITE_DETECTED_BY_RETAINED_PIN_HOLD" in mismatch.stderr
 assert pin.read_bytes()==old
 # Cryptographic self-hash alone is insufficient: replace the purported external pin too.
 compromised=root/"attacker_replaced.pin";compromised.write_text(capture(nonce))
 assert "EXACT_CALLER_PINNED_HIGHWATER" in verify(compromised).stdout
 assert compromised.read_bytes()!=old
 assert "PIN_CHALLENGE_MISMATCH_HOLD" in verify(pin,"2"*64,ok=False).stderr
 tampered=root/"tampered.pin"
 tampered.write_text(pin.read_text().replace("head_a=","head_x=",1))
 assert "PIN_SCHEMA_HOLD" in verify(tampered,ok=False).stderr
 shortened=root/"short.pin";shortened.write_bytes(old[:-2])
 assert "PIN_LINES_HOLD" in verify(shortened,ok=False).stderr
 # Full rollback to the original source-owned record makes the original pin match again.
 install(original)
 assert "EXACT_CALLER_PINNED_HIGHWATER" in verify(pin).stdout
 assert "COORDINATED_REWRITE_DETECTED_BY_RETAINED_PIN_HOLD" in verify(compromised,ok=False).stderr
 evidence={"schema":"sapphon-302-caller-pinned-highwater-v1",
 "three_archives_and_three_anchors_coordinately_rewritten":True,
 "source_owned_three_way_agreement_survives_rewrite":True,
 "unchanged_caller_retained_pin_detected_rewrite":True,
 "pin_replacement_allows_compromised_history":True,
 "stale_pin_after_restoration_rejected":True,
 "challenge_substitution_rejected":True,
 "noncanonical_and_truncated_pin_rejected":True,
 "actual_external_custody_verified":False,
 "independent_witnesses":0,"quorum_authority":"NONE",
 "admission":"DENY","winner":"NONE","recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>5:
  dest=pathlib.Path(sys.argv[5]);dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_302_CALLER_RETAINED_PIN_COORDINATED_REWRITE_HOLD")
