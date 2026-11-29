#!/usr/bin/env python3
"""SAPPHON-288 actual Ed25519 challenge, substitution, replay and HOLD integration."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile
if len(sys.argv)<7:raise SystemExit("usage: tests.py b288 b287 b285 b284 b283 b282 [evidence]")
B288,B287,B285,B284,B283,B282=[pathlib.Path(x).resolve() for x in sys.argv[1:7]]
A="a"*64;B="b"*64
R0=hashlib.sha256(b"prior-receipt").hexdigest();R1=hashlib.sha256(b"successor-B").hexdigest()
def run(args,success=True,env=None):
 e=os.environ.copy();e.pop("SAPPHON284_ABORT",None)
 if env:e.update(env)
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=30,env=e)
 if (p.returncode==0)!=success:raise AssertionError((args,p.returncode,p.stdout,p.stderr))
 return p
def write(p,s):p.write_text(s)
with tempfile.TemporaryDirectory(prefix="sapphon288-") as temp:
 root=pathlib.Path(temp);d=root/"state";d.mkdir()
 write(d/"rotation.lock","")
 run([B282,"pin",d]);run([B283,"enroll",d,A,R0]);run([B284,"prepare",d,B283,A,B,R1,R0])
 run([B284,"apply",d,B283],success=False,env={"SAPPHON284_ABORT":"after_writer_before_ack"})
 before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
 bundle=root/"bundle.txt"
 write(bundle,run([B287,"capture","sourceA",d,B285,B283,"stdout"]).stdout)
 key=root/"witness_private.pem";pub=root/"witness_public.pem"
 run(["openssl","genpkey","-algorithm","ED25519","-out",key])
 run(["openssl","pkey","-in",key,"-pubout","-out",pub])
 nonce="a"*64;next_nonce="b"*64
 challenge=root/"challenge.txt"
 write(challenge,run([B288,"challenge",bundle,"witnessA",nonce]).stdout)
 signature=root/"signature.bin"
 run(["openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",challenge,"-out",signature])
 verified=run([B288,"verify",challenge,signature,pub,bundle,"witnessA",nonce]).stdout
 assert "signature=VALID_ED25519" in verified and "independent_custody=UNVERIFIED" in verified
 assert "recovery_authorized=false" in verified
 claim1=root/"claim1.txt";write(claim1,verified)
 assert "CHALLENGE_SUBSTITUTION_OR_REPLAY_HOLD" in run([B288,"verify",challenge,signature,pub,bundle,"witnessA",next_nonce],success=False).stderr
 assert "CHALLENGE_SUBSTITUTION_OR_REPLAY_HOLD" in run([B288,"verify",challenge,signature,pub,bundle,"wrongWitness",nonce],success=False).stderr
 forged=root/"forged-sig.bin";forged.write_bytes(b"0"*64)
 assert "DETACHED_SIGNATURE_INVALID_HOLD" in run([B288,"verify",challenge,forged,pub,bundle,"witnessA",nonce],success=False).stderr
 challenge2=root/"challenge2.txt"
 write(challenge2,run([B288,"challenge",bundle,"witnessA",next_nonce]).stdout)
 sig2=root/"signature2.bin"
 run(["openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",challenge2,"-out",sig2])
 claim2=root/"claim2.txt"
 write(claim2,run([B288,"verify",challenge2,sig2,pub,bundle,"witnessA",next_nonce]).stdout)
 review=run([B288,"review",claim1,claim2]).stdout
 assert "SOURCE_OWNED_AGREEMENT" in review
 assert "REPLAYED_WITNESS_NONCE_HOLD" in run([B288,"review",claim1,claim1],success=False).stderr
 # Bundle substitution with another exact self-consistent snapshot is never silently accepted.
 changed=root/"changed.txt";write(changed,bundle.read_text().replace("sourceA","sourceB",1))
 assert "BUNDLE_HASH_MISMATCH" in run([B288,"challenge",changed,"witnessA",nonce],success=False).stderr
 after={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
 assert before==after,"SAPPHON_288_MUTATED_SOURCE_STATE"
 assert not (d/"transaction.ack").exists()
 report={"schema":"sapphon-288-detached-ed25519-v1","valid_signature":True,
 "fresh_nonce_checks":True,"repeated_witness_nonce_rejected":True,
 "invalid_signature_rejected":True,"witness_substitution_rejected":True,
 "bundle_substitution_rejected":True,"source_state_unmodified":True,
 "independently_authenticated_witnesses":0,"independent_admission":"DENY",
 "recovery_authorized":False,"lock_cleared":False,"winner":"NONE","decision":"HOLD"}
 if len(sys.argv)>7:
  dest=pathlib.Path(sys.argv[7]);dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print("SAPPHON_288_DETACHED_CHALLENGE_SOURCE_OWNED_HOLD")
