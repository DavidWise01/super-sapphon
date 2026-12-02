#!/usr/bin/env python3
"""SAPPHON-393 authenticated original/successor frozen archive signed commitments."""
import hashlib,pathlib,subprocess,sys,tempfile,shutil
binary,rust392,rust391,rust390,rust389,evidence=sys.argv[1:]
def sha(x):return hashlib.sha256(x).hexdigest()
def call(*args,ok=True):
 p=subprocess.run([str(x) for x in args],text=True,capture_output=True)
 assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td)
 def key(name):
  prv=d/(name+'.private.pem');pub=d/(name+'.public.pem')
  call('openssl','genpkey','-algorithm','Ed25519','-out',prv)
  call('openssl','pkey','-in',prv,'-pubout','-out',pub)
  return prv,pub,sha(pub.read_bytes())
 ka,pa,a=key('custodian_a');kb,pb,b=key('custodian_b');_,fake_pub,_=key('impostor')
 root='a'*64;enroll='b'*64
 original_archive='7'*64;successor_archive='8'*64
 prior_dir=d/'archive_prior';later_dir=d/'archive_later';prior_dir.mkdir();later_dir.mkdir()
 prior_ledger=d/'ledger_prior';later_ledger=d/'ledger_later'
 call(rust389,'init',prior_ledger,root,enroll,a,b)
 genesis=prior_ledger.read_bytes()
 def receipts(folder,index,nonce,pin375,pin377,records):
  result=[]
  for role,priv,pub,pin in [('a',ka,pa,a),('b',kb,pb,b)]:
   message=f'SAPPHON388CUSTODY|1|custodian={pin}|challenge={nonce}|prior_pin384={pin375}|successor_pin384={pin377}|prior_pin386={original_archive}|successor_pin386={successor_archive}|root={root}|enrollment367={enroll}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
   doc=folder/f'{index:06}.{role}.claim';sig=folder/f'{index:06}.{role}.sig';key=folder/f'{index:06}.{role}.pub'
   doc.write_text(message);key.write_bytes(pub.read_bytes())
   call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',doc,'-out',sig)
   result.append(sha(doc.read_bytes()))
  return result
 def row(before,index,nonce,cp,archive,ha,hb):
  prev=sha(before) if index==1 else before.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
  body=f'SAPPHON389|1|sequence={index}|challenge={nonce}|prior_pin384={cp}|successor_pin384={archive}|prior_pin386={original_archive}|successor_pin386={successor_archive}|claim_a_sha256={ha}|claim_b_sha256={hb}|previous={prev}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
  return before+(body+'|sha256='+sha(body.encode())+'\n').encode()
 def anchored(ledger,path):
  pieces=call(rust389,'capture',ledger).splitlines(keepends=True)
  assert len(pieces)==3
  path.write_text(''.join(pieces[:2]))
  pin=sha(path.read_bytes());assert pieces[-1].strip()=='OUTSIDE_SHA256|'+pin
  return pin
 def frozen(directory,count,path):
  pieces=call(rust391,'capture',directory,str(count),root,enroll,a,b).splitlines(keepends=True)
  assert len(pieces)==count*6+3
  path.write_text(''.join(pieces[:-1]))
  pin=sha(path.read_bytes());assert pieces[-1].strip()=='OUTSIDE_SHA256|'+pin
  return pin
 nonce1='1'*64;nonce2='4'*64
 ha,hb=receipts(prior_dir,1,nonce1,'2'*64,'3'*64,1)
 first=row(genesis,1,nonce1,'2'*64,'3'*64,ha,hb)
 prior_ledger.write_bytes(first)
 prior_cp=d/'prior_checkpoint';prior_pin=anchored(prior_ledger,prior_cp)
 prior_manifest=d/'prior_manifest';archive_pin1=frozen(prior_dir,1,prior_manifest)
 # Clone the original historical bytes, do not re-sign old claims.
 for p in prior_dir.iterdir():shutil.copy2(p,later_dir/p.name)
 hc,hd=receipts(later_dir,2,nonce2,'5'*64,'6'*64,2)
 second=row(first,2,nonce2,'5'*64,'6'*64,hc,hd)
 later_ledger.write_bytes(second)
 later_cp=d/'successor_checkpoint';later_pin=anchored(later_ledger,later_cp)
 later_manifest=d/'successor_manifest';archive_pin2=frozen(later_dir,2,later_manifest)
 args=[prior_ledger,prior_cp,prior_pin,later_ledger,later_cp,later_pin,root,enroll,a,b,rust392,rust391,rust390,rust389,prior_dir,'1',prior_manifest,archive_pin1,later_dir,'2',later_manifest,archive_pin2]
 challenge='9'*64
 def sign(label,private,who,nonce=challenge,orig389=prior_pin,next389=later_pin,orig391=archive_pin1,next391=archive_pin2,p=1,q=2):
  content=f'SAPPHON393CUSTODY|1|custodian={who}|challenge={nonce}|prior_pin389={orig389}|successor_pin389={next389}|prior_pin391={orig391}|successor_pin391={next391}|root={root}|enrollment367={enroll}|prior_challenges={p}|successor_challenges={q}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc=d/(label+'.claim');sig=d/(label+'.sig');doc.write_text(content)
  call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
  return doc,sig
 claim_a,sig_a=sign('cross_epoch_a',ka,a)
 claim_b,sig_b=sign('cross_epoch_b',kb,b)
 args.extend([challenge,claim_a,sig_a,pa,claim_b,sig_b,pb])
 def verify(values=args,ok=True):return call(binary,'verify',*values,ok=ok)
 assert 'prior_challenges=1|successor_challenges=2|authenticated_signers=2' in verify()
 def mutate(path,contents):
  old=path.read_bytes();path.write_bytes(contents);verify(ok=False);path.write_bytes(old)
 mutate(later_dir/'000001.a.claim',(later_dir/'000001.a.claim').read_bytes().replace(b'challenge='+nonce1.encode(),b'challenge='+('7'*64).encode()))
 mutate(later_dir/'000001.b.sig',b'0'*64)
 mutate(later_dir/'000002.a.pub',fake_pub.read_bytes())
 mutate(prior_manifest,prior_manifest.read_bytes().replace(b'watermark=.dlw',b'watermark=.bad',1))
 mutate(later_manifest,later_manifest.read_bytes().replace(b'watermark=.dlw',b'watermark=.bad',1))
 old=later_dir/'000001.a.sig';saved=old.read_bytes();old.unlink();verify(ok=False);old.write_bytes(saved)
 wrong=args.copy();wrong[2]='0'*64;verify(wrong,False)
 wrong=args.copy();wrong[5]='0'*64;verify(wrong,False)
 wrong=args.copy();wrong[-1]='0'*64;verify(wrong,False)
 wrong=args.copy();wrong[14]='2';verify(wrong,False)
 wrong=args.copy();wrong[18]='1';verify(wrong,False)
 # Signed disagreement, wrong pin, stale challenge, duplicated identity and key substitution.
 def changed_arg(index,val):
  altered=args.copy();altered[index]=val;verify(altered,False)
 changed_arg(22,'8'*64)
 changed_arg(23,d/'missing-claim')
 changed_arg(24,d/'missing-signature')
 changed_arg(25,fake_pub)
 changed_arg(28,fake_pub)
 changed_arg(26,claim_a)
 changed_arg(27,sig_a)
 changed_arg(27,d/'missing-signature-b')
 conflicting,conflict_sig=sign('conflict_b',kb,b,orig391='7'*64)
 altered=args.copy();altered[26]=conflicting;altered[27]=conflict_sig;verify(altered,False)
 replay,replay_sig=sign('stale_b',kb,b,nonce='8'*64)
 altered=args.copy();altered[26]=replay;altered[27]=replay_sig;verify(altered,False)
 mutate(claim_a,claim_a.read_bytes().replace(b'decision=HOLD',b'decision=PASS'))
 mutate(sig_b,b'0'*64)
 # Rehashed competing lineage must never be treated as the original predecessor.
 body=second.decode().splitlines()[2].rsplit('|sha256=',1)[0]
 wrongbody=body.replace('challenge='+nonce2,'challenge='+'7'*64)
 mutate(later_ledger,first+(wrongbody+'|sha256='+sha(wrongbody.encode())+'\n').encode())
 mutate(later_ledger,genesis)
 # A newly fabricated original history fails if the first anchored record differs.
 firstbody=first.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 changed=firstbody.replace('challenge='+nonce1,'challenge='+'9'*64)
 mutate(prior_ledger,genesis+(changed+'|sha256='+sha(changed.encode())+'\n').encode())
 # Signature verification survives private-key-file deletion.
 ka.unlink();kb.unlink()
 assert 'authenticated_signers=2' in verify()
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-393","prior_challenges":1,"successor_challenges":2,"historical_signatures_checked_across_views":6,"original_archival_bytes_preserved":"PASS","substituted_historical_evidence":"REJECTED","competing_branch":"REJECTED","missing_prior_receipt":"REJECTED","private_key_loss":"VERIFICATION_CONTINUES","outside_pin_independence":"UNVERIFIED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON393 signed frozen-archive succession commitments PASS; independent custody HOLD')
