#!/usr/bin/env python3
"""SAPPHON-391 frozen historical Ed25519 custody claim archive qualification."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust390,rust389,evidence=sys.argv[1:]
def sha(data):return hashlib.sha256(data).hexdigest()
def call(*args,ok=True):
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True)
 assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);archive=d/'historical_responses';archive.mkdir()
 def key(label):
  priv=d/(label+'.priv.pem');pub=d/(label+'.pub.pem')
  call('openssl','genpkey','-algorithm','Ed25519','-out',priv)
  call('openssl','pkey','-in',priv,'-pubout','-out',pub)
  return priv,pub,sha(pub.read_bytes())
 priv_a,pub_a,a=key('custodian_a')
 priv_b,pub_b,b=key('custodian_b')
 _,fake_pub,_=key('attacker_key')
 root='a'*64;enroll='b'*64
 ledger=d/'commitment389'
 call(rust389,'init',ledger,root,enroll,a,b)
 genesis=ledger.read_bytes()
 prior_archive='7'*64;successor_archive='8'*64
 def receipts(index,nonce,pin371,pin373,records):
  digests=[]
  for role,private,public,pin in [('a',priv_a,pub_a,a),('b',priv_b,pub_b,b)]:
   raw=f'SAPPHON388CUSTODY|1|custodian={pin}|challenge={nonce}|prior_pin384={pin371}|successor_pin384={pin373}|prior_pin386={prior_archive}|successor_pin386={successor_archive}|root={root}|enrollment367={enroll}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
   doc=archive/f'{index:06}.{role}.claim'
   sig=archive/f'{index:06}.{role}.sig'
   pub=archive/f'{index:06}.{role}.pub'
   doc.write_text(raw);pub.write_bytes(public.read_bytes())
   call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
   digests.append(sha(doc.read_bytes()))
  return digests
 def row(previous,index,nonce,pin371,pin373,ha,hb):
  prior=sha(previous) if index==1 else previous.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
  body=f'SAPPHON389|1|sequence={index}|challenge={nonce}|prior_pin384={pin371}|successor_pin384={pin373}|prior_pin386={prior_archive}|successor_pin386={successor_archive}|claim_a_sha256={ha}|claim_b_sha256={hb}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
  return previous+(body+'|sha256='+sha(body.encode())+'\n').encode()
 nonce1='1'*64;pin371='2'*64;pin373='3'*64
 ha1,hb1=receipts(1,nonce1,pin371,pin373,1)
 one=row(genesis,1,nonce1,pin371,pin373,ha1,hb1)
 ledger.write_bytes(one)
 lines=call(rust389,'capture',ledger).splitlines(keepends=True)
 assert len(lines)==3
 checkpoint=d/'original389';checkpoint.write_text(''.join(lines[:2]))
 fixedpin=sha(checkpoint.read_bytes())
 assert lines[2].strip()=='OUTSIDE_SHA256|'+fixedpin
 nonce2='4'*64;pin371b='5'*64;pin373b='6'*64
 ha2,hb2=receipts(2,nonce2,pin371b,pin373b,2)
 two=row(one,2,nonce2,pin371b,pin373b,ha2,hb2)
 ledger.write_bytes(two)
 captured=call(binary,'capture',archive,'2',root,enroll,a,b).splitlines(keepends=True)
 assert len(captured)==15, captured
 manifest=d/'original391'
 manifest.write_text(''.join(captured[:-1]))
 fixed_manifest=sha(manifest.read_bytes())
 assert captured[-1].strip()=='OUTSIDE_SHA256|'+fixed_manifest
 args=[ledger,checkpoint,fixedpin,root,enroll,a,b,rust390,rust389,archive,'2',manifest,fixed_manifest]
 def verify(params=args,ok=True):return call(binary,'verify',*params,ok=ok)
 assert 'challenges=2|signature_checks=4' in verify()
 def mutate(path,data):
  old=path.read_bytes();path.write_bytes(data);verify(ok=False);path.write_bytes(old)
 mutate(archive/'000001.a.claim',(archive/'000001.a.claim').read_bytes().replace(b'challenge='+nonce1.encode(),b'challenge='+('7'*64).encode()))
 mutate(archive/'000001.a.sig',b'0'*64)
 mutate(archive/'000002.b.pub',fake_pub.read_bytes())
 mutate(archive/'000002.a.claim',(archive/'000002.a.claim').read_bytes().replace(b'decision=HOLD',b'decision=PASS'))
 missing=archive/'000001.b.sig';old=missing.read_bytes();missing.unlink();verify(ok=False);missing.write_bytes(old)
 # Key loss does not preclude verification of retained historic signatures.
 priv_a.unlink();priv_b.unlink()
 assert 'signature_checks=4' in verify()
 wrong=args.copy();wrong[-1]='0'*64;verify(wrong,False)
 wrong=args.copy();wrong[2]='0'*64;verify(wrong,False)
 wrong=args.copy();wrong[10]='3';verify(wrong,False)
 mutate(manifest,manifest.read_bytes().replace(b'watermark=.dlw',b'watermark=.bad',1))
 # The original pinned challenge prefix excludes local rollback and a coherent fork.
 ledger.write_bytes(genesis);verify(ok=False)
 firstrow=one.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 newrow=firstrow.replace('challenge='+nonce1,'challenge='+'7'*64)
 ledger.write_bytes(genesis+(newrow+'|sha256='+sha(newrow.encode())+'\n').encode())
 assert 'challenges=1' in call(rust389,'audit',ledger,root,enroll,a,b)
 verify(ok=False)
 # Replacing the expected nonce-ledger pin alone cannot replace the frozen signed archive.
 repin=call(rust389,'capture',ledger).splitlines(keepends=True)
 checkpoint.write_text(''.join(repin[:2]))
 changed=args.copy();changed[2]=sha(checkpoint.read_bytes());verify(changed,False)
 ledger.write_bytes(two);checkpoint.write_text(''.join(lines[:2]))
 assert 'signature_checks=4' in verify()
 # Coordinated replacement of BOTH expected pins plus all signing-key controlled original bytes remains unprevented.
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-391","historical_claims":4,"reverified_ed25519_signatures":4,"fixed_complete_archive":"MATCH","missing_historical_signature":"REJECTED","altered_claim":"REJECTED","substituted_public_key":"REJECTED","original_pin_rollback":"REJECTED","coherent_branch_fork":"REJECTED","source_owned_coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON391 frozen complete cross-session archive and four original Ed25519 signature checks PASS; independent custody HOLD')
