#!/usr/bin/env python3
"""SAPPHON-303 — signed pin challenge, separate signature and simulated custody.
All keys and archives are synthetic. Three source-owned histories are not independent.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<6:raise SystemExit("usage b303 b302 b300 b299 b298 [output]")
B303,B302,B300,B299,B298=[pathlib.Path(x).resolve() for x in sys.argv[1:6]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=25)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def history(entries):
 prev="0"*64;data=b""
 for n,(who,nonce,proof,enroll) in enumerate(entries,1):
  base=f"SAPPHON298|1|{n}|{who}|{nonce}|{proof}|{sha((who+nonce).encode())}|{sha((who+proof).encode())}|{enroll}|{prev}"
  data+=(base+"|"+sha(base.encode())+"\n").encode();prev=sha(base.encode())
 return data
with tempfile.TemporaryDirectory(prefix="sapphon303-") as temp:
 root=pathlib.Path(temp);pair=[]
 for label in "ABC":
  p=root/("archive"+label);p.mkdir()
  a=root/(label+".anchor")
  pair.extend([p,a])
 original=[("A","a"*64,"b"*64,"c"*64)]
 changed=[("A","d"*64,"e"*64,"f"*64)]
 def install(entries):
  b=history(entries)
  for i in (0,2,4):
   p,a=pair[i:i+2]
   (p/"signed-challenges.log").write_bytes(b)
   a.write_text(run(B298,"capture",p,"stdout").stdout)
 def keys(label):
  priv=root/(label+".key");pub=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",priv)
  run("openssl","pkey","-in",priv,"-pubout","-out",pub)
  return priv,pub
 install(original)
 pin_nonce="1"*64;cust_nonce="2"*64
 pin=root/"fixed-pin";pin.write_text(run(B302,"capture",B300,B299,B298,*pair,pin_nonce,"stdout").stdout)
 signer,pub=keys("custody")
 enrollment=root/"enrollment"
 enrollment.write_text(run(B303,"enroll","same_controller",pub,"stdout").stdout)
 challenge=root/"challenge"
 challenge.write_text(run(B303,"challenge",pin,enrollment,pub,cust_nonce,"stdout").stdout)
 sig=root/"signature"
 run("openssl","pkeyutl","-sign","-rawin","-inkey",signer,"-in",challenge,"-out",sig)
 def verify(challenge_file=challenge,signature=sig,pin_file=pin,enroll=enrollment,key=pub,nonce=cust_nonce,files=pair,ok=True):
  return run(B303,"verify",challenge_file,signature,pin_file,enroll,key,B302,B300,B299,B298,*files,pin_nonce,nonce,ok=ok)
 result=verify().stdout
 assert "signature=VALID_ED25519" in result and "independent_witnesses=0" in result
 assert "recovery_authorized=false" in result and "quorum_authority=NONE" in result
 assert "signature=VALID_ED25519" in verify().stdout
 # Signatures are valid, but all archives, signers and pin are locally controlled.
 assert "SIGNED_CHALLENGE_BINDING_OR_REPLAY_HOLD" in verify(nonce="3"*64,ok=False).stderr
 false_sign=root/"false.sig";false_sign.write_bytes(b"0"*64)
 assert "SIGNATURE_REJECTED_HOLD" in verify(signature=false_sign,ok=False).stderr
 other_priv,other_pub=keys("substitute")
 assert "ENROLL_PIN_OR_DIGEST_MISMATCH_HOLD" in verify(key=other_pub,ok=False).stderr
 # Rewrite all three archive histories AND detached per-archive anchors.
 install(changed)
 assert "THREE_IDENTICAL_SOURCE_OWNED_HOLD" in run(B300,"reconcile",B299,B298,*pair).stdout
 assert "HIGHWATER_CHANGED_OR_UNVERIFIED_HOLD" in verify(ok=False).stderr
 # Re-sign a substituted reference with the SAME signing key: still not independent.
 compromised=root/"compromised.pin"
 compromised.write_text(run(B302,"capture",B300,B299,B298,*pair,pin_nonce,"stdout").stdout)
 rec2=root/"challenge-rewritten";rec2.write_text(run(B303,"challenge",compromised,enrollment,pub,cust_nonce,"stdout").stdout)
 sig2=root/"signature-rewritten"
 run("openssl","pkeyutl","-sign","-rawin","-inkey",signer,"-in",rec2,"-out",sig2)
 accepted=verify(challenge_file=rec2,signature=sig2,pin_file=compromised).stdout
 assert "signature=VALID_ED25519" in accepted and "independent_witnesses=0" in accepted
 assert "SIGNED_CHALLENGE_BINDING_OR_REPLAY_HOLD" in verify(challenge_file=rec2,signature=sig2,ok=False).stderr
 evidence={"schema":"sapphon-303-detached-signature-v1",
 "synthetic_ed25519_signature_verified":True,"restart_reverification":True,
 "challenge_nonce_mismatch_rejected":True,"forged_signature_rejected":True,
 "substituted_public_key_rejected":True,"unchanged_highwater_catches_rewrite":True,
 "same_controller_can_resign_replaced_pin":True,"cryptographic_agreement_not_independence":True,
 "external_independent_enrollment":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>6:
  path=pathlib.Path(sys.argv[6]);path.parent.mkdir(parents=True,exist_ok=True)
  path.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_303_SIGNED_PIN_CUSTODY_NO_INDEPENDENT_QUORUM_HOLD")
