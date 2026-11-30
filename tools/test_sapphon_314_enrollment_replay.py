#!/usr/bin/env python3
"""SAPPHON-314 native challenge replay + pinned enrollment + real Ed25519 over native 313.
Synthetic controllers and a caller-held fingerprint remain non-independent.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
if len(sys.argv)<7:raise SystemExit("usage b314 b313 b312 b311 b308 b307 [evidence]")
B314,B313,B312,B311,B308,B307=[pathlib.Path(v).resolve() for v in sys.argv[1:7]]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True,timeout=30)
 if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def chain(entries):
 head="0"*64;output=b""
 for i,(nonce,pair) in enumerate(entries,1):
  f=["SAPPHON307","1",str(i),nonce,pair]+[sha(f"{i}-{j}".encode()) for j in range(8)]+[head]
  base="|".join(f);head=sha(base.encode());output+=(base+"|"+head+"\n").encode()
 return output
with tempfile.TemporaryDirectory(prefix="sapphon314-") as td:
 root=pathlib.Path(td);dirs=[root/("archive"+x) for x in "ABC"]
 for d in dirs:d.mkdir()
 original=[("a"*64,"b"*64)];altered=[("f"*64,"e"*64)]
 def install(i,entries,label):
  directory=dirs[i];(directory/"custody-pairs.log").write_bytes(chain(entries))
  tip=root/(label+".tip");tip.write_text(run(B307,"capture",directory,"stdout").stdout)
  cp=root/(label+".cp");cp.write_text(run(B308,"capture",B307,directory,tip,"c"*64,"stdout").stdout)
  return (directory,tip,cp)
 def flat(rows):return [x for t in rows for x in t]
 def freeze(rows,label):
  p=root/(label+".freeze")
  p.write_text(run(B311,"freeze",rows[0][2],rows[0][1],rows[1][2],rows[1][1],rows[2][2],rows[2][1],"stdout").stdout)
  return p
 def snapshot(rows,fr,label):
  p=root/(label+".snap")
  p.write_text(run(B312,"snapshot",B311,B308,B307,fr,*flat(rows),"stdout").stdout)
  return p
 def kp(name):
  priv=root/(name+".priv");pub=root/(name+".pub")
  run("openssl","genpkey","-algorithm","ED25519","-out",priv)
  run("openssl","pkey","-in",priv,"-pubout","-out",pub)
  return priv,pub
 def signed(name,nonce,snap,fr,priv,pub):
  r=root/(name+".receipt");s=root/(name+".sig")
  r.write_text(run(B313,"receipt",snap,fr,pub,nonce,"stdout").stdout)
  run("openssl","pkeyutl","-sign","-rawin","-inkey",priv,"-in",r,"-out",s)
  return r,s
 original_rows=[install(i,original,"original"+str(i)) for i in range(3)]
 original_freeze=freeze(original_rows,"original")
 modified_a=install(0,altered,"modifiedA");modified_b=install(1,altered,"modifiedB")
 current=[modified_a,modified_b,original_rows[2]]
 fr=original_freeze;snap=snapshot(current,fr,"baseline")
 priv,pub=kp("custodian")
 enroll=root/"enrollment"
 enroll.write_text(run(B314,"enroll",pub,"custodian_alpha","stdout").stdout)
 enrol_pin=sha(enroll.read_bytes());pub_pin=sha(pub.read_bytes())
 registry=root/"challenge-history";registry.mkdir()
 nonce1="1"*64;nonce2="2"*64
 rec1,sig1=signed("first",nonce1,snap,fr,priv,pub)
 def accept(rec,sig,nonce,reg=registry,ep=enroll,pk=pub,ep_pin=enrol_pin,pk_pin=pub_pin,rows=current,ss=snap,ff=fr,ok=True):
  return run(B314,"accept",reg,ep,pk,ep_pin,pk_pin,rec,sig,nonce,B313,ss,ff,B312,B311,B308,B307,*flat(rows),ok=ok)
 first=accept(rec1,sig1,nonce1).stdout
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in first
 assert "independent_witnesses=0" in first
 row1=(registry/"signed-challenges.log").read_bytes()
 first_anchor=root/"first.anchor"
 first_anchor.write_text(run(B314,"capture",registry,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B314,"readback",registry,first_anchor).stdout
 assert "CHALLENGE_REPLAY_ACROSS_RESTART_HOLD" in accept(rec1,sig1,nonce1,ok=False).stderr
 rec2,sig2=signed("second",nonce2,snap,fr,priv,pub)
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in accept(rec2,sig2,nonce2).stdout
 latest=root/"latest.anchor";latest.write_text(run(B314,"capture",registry,"stdout").stdout)
 assert "rows=2" in run(B314,"audit",registry).stdout
 assert "EXACT_SOURCE_OWNED" in run(B314,"readback",registry,latest).stdout
 assert "CHALLENGE_REPLAY_ACROSS_RESTART_HOLD" in accept(rec2,sig2,nonce2,ok=False).stderr
 assert "NATIVE313_SIGNATURE_OR_CONTINUITY_REJECTED_HOLD" in accept(rec1,sig1,"3"*64,ok=False).stderr
 priv_bad,pub_bad=kp("controller-replacement")
 assert "PINNED_PUBLIC_KEY_REPLACED_HOLD" in accept(rec2,sig2,"4"*64,pk=pub_bad,ok=False).stderr
 altered_enroll=root/"attacker.enroll"
 altered_enroll.write_text(run(B314,"enroll",pub_bad,"custodian_alpha","stdout").stdout)
 assert "PINNED_ENROLLMENT_REPLACED_HOLD" in accept(rec2,sig2,"4"*64,ep=altered_enroll,ok=False).stderr
 # Crash-free self-consistent rollback is detected against an unchanged detached head.
 (registry/"signed-challenges.log").write_bytes(row1)
 assert "DETACHED_HIGHWATER_MISMATCH_HOLD" in run(B314,"readback",registry,latest,ok=False).stderr
 assert "EXACT_SOURCE_OWNED" in run(B314,"readback",registry,first_anchor).stdout
 # Fully source-owned replacement creates a new valid independent-looking local world,
 # but never raises the authenticated witness count or authorizes recovery.
 changed_c=install(2,altered,"modifiedC")
 all_replaced=[modified_a,modified_b,changed_c]
 forged_fr=freeze(all_replaced,"forged")
 forged_snap=snapshot(all_replaced,forged_fr,"forged")
 forged_rec,forged_sig=signed("forged-original-key","5"*64,forged_snap,forged_fr,priv,pub)
 forged_reg=root/"forged-registry";forged_reg.mkdir()
 claim=accept(forged_rec,forged_sig,"5"*64,reg=forged_reg,rows=all_replaced,ss=forged_snap,ff=forged_fr).stdout
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in claim and "independent_witnesses=0" in claim
 forged_anchor=root/"forged.anchor"
 forged_anchor.write_text(run(B314,"capture",forged_reg,"stdout").stdout)
 assert "EXACT_SOURCE_OWNED" in run(B314,"readback",forged_reg,forged_anchor).stdout
 # Replacing signing identity AND enrollment AND expected fingerprint also locally succeeds.
 attacker_enroll=root/"controller-new.enroll"
 attacker_enroll.write_text(run(B314,"enroll",pub_bad,"custodian_alpha","stdout").stdout)
 bad_rec,bad_sig=signed("forged-rekeyed","6"*64,forged_snap,forged_fr,priv_bad,pub_bad)
 new_enroll_pin=sha(attacker_enroll.read_bytes());new_pub_pin=sha(pub_bad.read_bytes())
 replacement=root/"replace-all";replacement.mkdir()
 complete=accept(bad_rec,bad_sig,"6"*64,reg=replacement,ep=attacker_enroll,pk=pub_bad,ep_pin=new_enroll_pin,pk_pin=new_pub_pin,rows=all_replaced,ss=forged_snap,ff=forged_fr).stdout
 assert "SIGNED_CHALLENGE_CONSUMED_SOURCE_OWNED" in complete and "independent_witnesses=0" in complete
 evidence={"schema":"sapphon-314-pinned-enrollment-nonce-highwater-v1",
 "ed25519_313_revalidated":True,"first_nonce_accepted":True,
 "replay_after_restart_rejected":True,"second_fresh_nonce_accepted":True,
 "wrong_nonce_for_signature_rejected":True,"pinned_enrollment_replacement_rejected":True,
 "pinned_key_replacement_rejected":True,"detached_highwater_rollback_detected":True,
 "compromised_original_signing_key_resigns_new_local_baseline":True,
 "controller_can_replace_key_enrollment_and_trust_anchor":True,
 "independently_authenticated_custodian":False,"independent_witnesses":0,
 "quorum_authority":"NONE","admission":"DENY","winner":"NONE",
 "recovery_authorized":False,"decision":"HOLD"}
 if len(sys.argv)>7:
  out=pathlib.Path(sys.argv[7]);out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_314_PINNED_ENROLLMENT_REPLAY_QUALIFIED_HOLD")
