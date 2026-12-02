#!/usr/bin/env python3
"""SAPPHON-388: signed assertions over two frozen cross-session historical archives."""
import hashlib,pathlib,subprocess,sys,tempfile,shutil
binary,rust388,rust387,rust386,rust385,rust384,evidence=sys.argv[1:]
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
 call(rust384,'init',prior_ledger,root,enroll,a,b)
 genesis=prior_ledger.read_bytes()
 def receipts(folder,index,nonce,pin375,pin377,records):
  result=[]
  for role,priv,pub,pin in [('a',ka,pa,a),('b',kb,pb,b)]:
   message=f'SAPPHON383CUSTODY|1|custodian={pin}|challenge={nonce}|prior_pin379={pin375}|successor_pin379={pin377}|prior_pin381={original_archive}|successor_pin381={successor_archive}|root={root}|enrollment367={enroll}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
   doc=folder/f'{index:06}.{role}.claim';sig=folder/f'{index:06}.{role}.sig';key=folder/f'{index:06}.{role}.pub'
   doc.write_text(message);key.write_bytes(pub.read_bytes())
   call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',doc,'-out',sig)
   result.append(sha(doc.read_bytes()))
  return result
 def row(before,index,nonce,cp,archive,ha,hb):
  prev=sha(before) if index==1 else before.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
  body=f'SAPPHON384|1|sequence={index}|challenge={nonce}|prior_pin379={cp}|successor_pin379={archive}|prior_pin381={original_archive}|successor_pin381={successor_archive}|claim_a_sha256={ha}|claim_b_sha256={hb}|previous={prev}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
  return before+(body+'|sha256='+sha(body.encode())+'\n').encode()
 def anchored(ledger,path):
  pieces=call(rust384,'capture',ledger).splitlines(keepends=True)
  assert len(pieces)==3
  path.write_text(''.join(pieces[:2]))
  pin=sha(path.read_bytes());assert pieces[-1].strip()=='OUTSIDE_SHA256|'+pin
  return pin
 def frozen(directory,count,path):
  pieces=call(rust386,'capture',directory,str(count),root,enroll,a,b).splitlines(keepends=True)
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
 args=[prior_ledger,prior_cp,prior_pin,later_ledger,later_cp,later_pin,root,enroll,a,b,rust387,rust386,rust385,rust384,prior_dir,'1',prior_manifest,archive_pin1,later_dir,'2',later_manifest,archive_pin2]
 ledger389=d/'commitment389'
 frozen=[ledger389,root,enroll,a,b]
 assert 'INITIALIZED' in call(binary,'init',*frozen)
 def sign(label,private,who,nonce,orig384=prior_pin,next384=later_pin,orig386=archive_pin1,next386=archive_pin2):
  content=f'SAPPHON388CUSTODY|1|custodian={who}|challenge={nonce}|prior_pin384={orig384}|successor_pin384={next384}|prior_pin386={orig386}|successor_pin386={next386}|root={root}|enrollment367={enroll}|prior_challenges=1|successor_challenges=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc=d/(label+'.claim');sig=d/(label+'.sig');doc.write_text(content)
  call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
  return doc,sig
 def append(nonce,claim_a,sig_a,claim_b,sig_b,pk_a=pa,pk_b=pb,expected_prior_pin=prior_pin,ok=True):
  values=args.copy();values[2]=expected_prior_pin
  return call(binary,'record',*frozen,rust388,*values,nonce,claim_a,sig_a,pk_a,claim_b,sig_b,pk_b,ok=ok)
 nonce1='9'*64;nonce2='8'*64
 claim1a,sig1a=sign('first_a',ka,a,nonce1)
 claim1b,sig1b=sign('first_b',kb,b,nonce1)
 assert 'sequence=1' in append(nonce1,claim1a,sig1a,claim1b,sig1b)
 first=ledger389.read_bytes()
 # New process on each call; replayed challenge must fail after restart.
 append(nonce1,claim1a,sig1a,claim1b,sig1b,ok=False)
 assert first==ledger389.read_bytes()
 pieces=call(binary,'capture',ledger389).splitlines(keepends=True)
 assert len(pieces)==3
 original_cp=d/'original389';original_cp.write_text(''.join(pieces[:2]))
 original_pin=sha(original_cp.read_bytes())
 assert pieces[2].strip()=='OUTSIDE_SHA256|'+original_pin
 assert 'pinned_challenges=1|current_challenges=1' in call(binary,'compare',ledger389,original_cp,original_pin,a,b)
 claim2a,sig2a=sign('second_a',ka,a,nonce2)
 claim2b,sig2b=sign('second_b',kb,b,nonce2)
 assert 'sequence=2' in append(nonce2,claim2a,sig2a,claim2b,sig2b)
 second=ledger389.read_bytes()
 assert 'pinned_challenges=1|current_challenges=2' in call(binary,'compare',ledger389,original_cp,original_pin,a,b)
 append(nonce2,claim2a,sig2a,claim2b,sig2b,ok=False)
 assert second==ledger389.read_bytes()
 # Real signatures with contradictory original archive claims fail rather than selecting a winner.
 n3='7'*64
 good_a,good_sig=sign('third_a',ka,a,n3)
 conflict_b,conflict_sig=sign('conflict_b',kb,b,n3,orig386='6'*64)
 append(n3,good_a,good_sig,conflict_b,conflict_sig,ok=False)
 good_b,good_bsig=sign('third_b',kb,b,n3)
 append(n3,good_a,good_sig,good_b,good_bsig,pk_b=fake_pub,ok=False)
 append(n3,good_a,good_sig,d/'missing',good_bsig,ok=False)
 append(n3,good_a,good_sig,good_b,d/'missing-signature',ok=False)
 append(n3,good_a,good_sig,good_b,good_bsig,expected_prior_pin='0'*64,ok=False)
 append(n3,good_a,good_sig,claim1b,sig1b,ok=False)
 assert ledger389.read_bytes()==second
 # Historical pin holds against rollback even when registry is locally rewritten.
 ledger389.write_bytes(first.splitlines(keepends=True)[0])
 call(binary,'compare',ledger389,original_cp,original_pin,a,b,ok=False)
 firstrow=first.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 forged=firstrow.replace('challenge='+nonce1,'challenge='+'6'*64)
 ledger389.write_bytes((first.decode().splitlines(keepends=True)[0]+forged+'|sha256='+sha(forged.encode())+'\n').encode())
 assert 'challenges=1' in call(binary,'audit',*frozen)
 call(binary,'compare',ledger389,original_cp,original_pin,a,b,ok=False)
 # Coordinated control of the caller-held original outside pin defeats independent finality.
 replacement=call(binary,'capture',ledger389).splitlines(keepends=True)
 original_cp.write_text(''.join(replacement[:2]))
 assert 'CALLER_SUPPLIED_UNVERIFIED' in call(binary,'compare',ledger389,original_cp,sha(original_cp.read_bytes()),a,b)
 ledger389.write_bytes(second);original_cp.write_text(''.join(pieces[:2]))
 assert 'pinned_challenges=1|current_challenges=2' in call(binary,'compare',ledger389,original_cp,original_pin,a,b)
 call(binary,'compare',ledger389,original_cp,'0'*64,a,b,ok=False)
 ledger389.write_bytes(second[:-1]);call(binary,'audit',*frozen,ok=False);ledger389.write_bytes(second)
 lock=pathlib.Path(str(ledger389)+'.lock')
 lock.write_text('busy');call(binary,'audit',*frozen,ok=False);lock.unlink()
 # Signing keys removed only after the signed historical claims have been qualified.
 ka.unlink();kb.unlink()
 assert 'challenges=2' in call(binary,'audit',*frozen)
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-389","persistent_signed_challenges":2,"cryptographic_custodians":2,"cross_process_replay":"REJECTED","signed_conflicting_original_archive":"REJECTED","substituted_public_key":"REJECTED","missing_signed_claim":"REJECTED","original_pin_rollback":"REJECTED","coherent_fork":"REJECTED","source_controlled_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON389 two persistent signed cross-session challenges PASS; independent custody HOLD')
