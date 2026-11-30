#!/usr/bin/env python3
"""SAPPHON-313 real Ed25519 pinned challenge over native 312/311/308/307 minority.
Synthetic keys: cryptographic validity never establishes independent custody.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<6:raise SystemExit("usage b313 b312 b311 b308 b307 [evidence]")
B313,B312,B311,B308,B307=[pathlib.Path(x).resolve() for x in sys.argv[1:6]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def ledger(entries):
 prev="0"*64;out=b""
 for n,(nonce,pair) in enumerate(entries,1):
  cols=["SAPPHON307","1",str(n),nonce,pair]+[sha(f"{n}/{i}".encode()) for i in range(8)]+[prev]
  body="|".join(cols);out+=(body+"|"+sha(body.encode())+"\n").encode();prev=sha(body.encode())
 return out
with tempfile.TemporaryDirectory(prefix="sapphon313-") as tmp:
 root=pathlib.Path(tmp)
 dirs=[root/("archive"+v) for v in "ABC"]
 for d in dirs:d.mkdir()
 original=[("a"*64,"b"*64)]
 changed=[("f"*64,"e"*64)]
 def install(idx,entries,label):
  d=dirs[idx]
  (d/"custody-pairs.log").write_bytes(ledger(entries))
  tip=root/(label+".tip")
  tip.write_text(run(B307,"capture",d,"stdout").stdout)
  cp=root/(label+".cp")
  cp.write_text(run(B308,"capture",B307,d,tip,"c"*64,"stdout").stdout)
  return (d,tip,cp)
 def flat(triples):return [v for tri in triples for v in tri]
 def freeze(records,label):
  p=root/(label+".freeze")
  p.write_text(run(B311,"freeze",records[0][2],records[0][1],records[1][2],records[1][1],records[2][2],records[2][1],"stdout").stdout)
  return p
 def snap(records,fr,label):
  p=root/(label+".snap")
  p.write_text(run(B312,"snapshot",B311,B308,B307,fr,*flat(records),"stdout").stdout)
  return p
 def keypair(label):
  sk=root/(label+".priv");pk=root/(label+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",sk)
  run("openssl","pkey","-in",sk,"-pubout","-out",pk)
  return sk,pk
 nonce="1"*64
 def signed(snap_path,fr,sk,pk,label):
  receipt=root/(label+".receipt")
  receipt.write_text(run(B313,"receipt",snap_path,fr,pk,nonce,"stdout").stdout)
  signature=root/(label+".sig")
  run("openssl","pkeyutl","-sign","-rawin","-inkey",sk,"-in",receipt,"-out",signature)
  return receipt,signature
 def verify(rec,sig,pk,anchor,snapshot,fr,records,challenge=nonce,ok=True):
  return run(B313,"verify",rec,sig,pk,anchor,snapshot,fr,challenge,B312,B311,B308,B307,*flat(records),ok=ok)
 frozen=[install(i,original,"orig"+str(i)) for i in range(3)]
 original_freeze=freeze(frozen,"original")
 changed_a=install(0,changed,"changedA")
 changed_b=install(1,changed,"changedB")
 current=[changed_a,changed_b,frozen[2]]
 initial_snap=snap(current,original_freeze,"baseline")
 sk,pk=keypair("custodian")
 anchor=sha(pk.read_bytes())
 receipt,sig=signed(initial_snap,original_freeze,sk,pk,"attest")
 out=verify(receipt,sig,pk,anchor,initial_snap,original_freeze,current).stdout
 assert "signature=VALID_ED25519" in out
 assert "continuity=FROZEN_MINORITY_CONTINUES_HOLD" in out
 assert "independent_witnesses=0" in out and "recovery_authorized=false" in out
 assert "VALID_ED25519" in verify(receipt,sig,pk,anchor,initial_snap,original_freeze,current).stdout
 assert "RECEIPT_CHALLENGE_OR_REFERENCE_MISMATCH_HOLD" in verify(receipt,sig,pk,anchor,initial_snap,original_freeze,current,challenge="2"*64,ok=False).stderr
 bad_sig=root/"bad.sig";bad_sig.write_bytes(b"x"*64)
 assert "SIGNATURE_INVALID_HOLD" in verify(receipt,bad_sig,pk,anchor,initial_snap,original_freeze,current,ok=False).stderr
 attacker_sk,attacker_pk=keypair("attacker")
 assert "PINNED_PUBLIC_KEY_REPLACED_HOLD" in verify(receipt,sig,attacker_pk,anchor,initial_snap,original_freeze,current,ok=False).stderr
 assert "PINNED_PUBLIC_KEY_REPLACED_HOLD" in verify(receipt,sig,pk,"0"*64,initial_snap,original_freeze,current,ok=False).stderr
 # Mutation in all three archives invalidates minority continuity even with a valid original signature.
 changed_c=install(2,changed,"changedC")
 all_changed=[changed_a,changed_b,changed_c]
 assert "NATIVE312_MINORITY_NOT_CONTINUOUS_HOLD" in verify(receipt,sig,pk,anchor,initial_snap,original_freeze,all_changed,ok=False).stderr
 # Full replacement of baseline & challenge signature using original compromised signing key.
 forged_freeze=freeze(all_changed,"forged")
 forged_snap=snap(all_changed,forged_freeze,"forged")
 forged_rec,forged_sig=signed(forged_snap,forged_freeze,sk,pk,"forged-original-key")
 forged=verify(forged_rec,forged_sig,pk,anchor,forged_snap,forged_freeze,all_changed).stdout
 assert "signature=VALID_ED25519" in forged and "independent_witnesses=0" in forged
 # Attacker-controlled different key fails fixed old trust anchor, but passes if trust anchor is substituted.
 attacker_rec,attacker_sig=signed(forged_snap,forged_freeze,attacker_sk,attacker_pk,"attacker-key")
 assert "PINNED_PUBLIC_KEY_REPLACED_HOLD" in verify(attacker_rec,attacker_sig,attacker_pk,anchor,forged_snap,forged_freeze,all_changed,ok=False).stderr
 new_anchor=sha(attacker_pk.read_bytes())
 assert "signature=VALID_ED25519" in verify(attacker_rec,attacker_sig,attacker_pk,new_anchor,forged_snap,forged_freeze,all_changed).stdout
 summary={"schema":"sapphon-313-signed-external-reference-v1",
  "real_ed25519_signature_verified":True,
  "pinned_key_prevents_substitution":True,
  "challenge_mismatch_rejected":True,
  "forged_signature_rejected":True,
  "native_312_frozen_minority_qualified":True,
  "minority_subsequent_rewrite_blocks_original_reference":True,
  "compromised_original_private_key_can_resign_replaced_baseline":True,
  "attacker_key_and_pinned_reference_rewrite_escapes_local_detection":True,
  "trusted_independent_controller":False,"independent_witnesses":0,
  "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
  "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>6:
  out=pathlib.Path(sys.argv[6]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_313_PINNED_ED25519_EXTERNAL_REFERENCE_HOLD")
