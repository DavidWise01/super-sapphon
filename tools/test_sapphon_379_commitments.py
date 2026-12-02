#!/usr/bin/env python3
"""SAPPHON-379 persistent authenticated signed commitments; replay and historical forks."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust378,rust377,rust376,rust375,evidence=sys.argv[1:]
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
 ledger=d/'nonce375'
 call(rust375,'init',ledger,root,enroll,a,b)
 genesis=ledger.read_bytes()
 def receipts(index,nonce,pin371,pin373,records):
  digests=[]
  for role,private,public,pin in [('a',priv_a,pub_a,a),('b',priv_b,pub_b,b)]:
   raw=f'SAPPHON374CUSTODY|1|custodian={pin}|challenge={nonce}|archive373_sha256={pin373}|anchor371_sha256={pin371}|root={root}|enrollment367={enroll}|records={records}|retention=CLAIMED_NOT_INDEPENDENTLY_VERIFIED|transport=LOCAL_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
   doc=archive/f'{index:06}.{role}.response'
   sig=archive/f'{index:06}.{role}.sig'
   pub=archive/f'{index:06}.{role}.pub'
   doc.write_text(raw);pub.write_bytes(public.read_bytes())
   call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
   digests.append(sha(doc.read_bytes()))
  return digests
 def row(previous,index,nonce,pin371,pin373,ha,hb):
  prior=sha(previous) if index==1 else previous.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
  body=f'SAPPHON375|1|sequence={index}|challenge={nonce}|anchor371_sha256={pin371}|archive373_sha256={pin373}|response_a_sha256={ha}|response_b_sha256={hb}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
  return previous+(body+'|sha256='+sha(body.encode())+'\n').encode()
 nonce1='1'*64;pin371='2'*64;pin373='3'*64
 ha1,hb1=receipts(1,nonce1,pin371,pin373,1)
 one=row(genesis,1,nonce1,pin371,pin373,ha1,hb1)
 ledger.write_bytes(one)
 lines=call(rust375,'capture',ledger).splitlines(keepends=True)
 assert len(lines)==3
 checkpoint=d/'original375';checkpoint.write_text(''.join(lines[:2]))
 fixedpin=sha(checkpoint.read_bytes())
 assert lines[2].strip()=='OUTSIDE_SHA256|'+fixedpin
 args=[ledger,checkpoint,fixedpin,root,enroll,a,b,rust376,rust375,archive,'2']
 nonce2='4'*64;pin371b='5'*64;pin373b='6'*64
 ha2,hb2=receipts(2,nonce2,pin371b,pin373b,2)
 two=row(one,2,nonce2,pin371b,pin373b,ha2,hb2)
 ledger.write_bytes(two)
 captured=call(rust377,'capture',archive,'2',root,enroll,a,b).splitlines(keepends=True)
 assert len(captured)==15
 original=d/'archive377'
 original.write_text(''.join(captured[:-1]))
 expected=sha(original.read_bytes())
 assert captured[-1].strip()=='OUTSIDE_SHA256|'+expected
 ledger379=d/'commitment379'
 frozen=[ledger379,root,enroll,a,b]
 assert 'INITIALIZED' in call(binary,'init',*frozen)
 def signed_claim(label,priv,who,nonce,historypin=fixedpin,archivepin=expected):
  msg=f'SAPPHON378CUSTODY|1|custodian={who}|challenge={nonce}|pin375={historypin}|pin377={archivepin}|root={root}|enrollment367={enroll}|records=2|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc=d/(label+'.claim');sig=d/(label+'.sig');doc.write_text(msg)
  call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',doc,'-out',sig)
  return doc,sig
 def append(nonce,da,sa,db,sb,ka=pub_a,kb=pub_b,ok=True,manifestpin=expected):
  return call(binary,'record',*frozen,rust378,ledger,checkpoint,fixedpin,rust377,rust376,rust375,archive,'2',original,manifestpin,nonce,da,sa,ka,db,sb,kb,ok=ok)
 nonce1='9'*64;nonce2='8'*64
 xa,sa1=signed_claim('a1',priv_a,a,nonce1);xb,sb1=signed_claim('b1',priv_b,b,nonce1)
 assert 'sequence=1' in append(nonce1,xa,sa1,xb,sb1)
 first=ledger379.read_bytes()
 # Each executable call is a new process; spent nonces survive the restart.
 append(nonce1,xa,sa1,xb,sb1,ok=False)
 assert first==ledger379.read_bytes()
 anchor379_lines=call(binary,'capture',ledger379).splitlines(keepends=True)
 assert len(anchor379_lines)==3
 anchor379=d/'original379';anchor379.write_text(''.join(anchor379_lines[:2]))
 pin379=sha(anchor379.read_bytes())
 assert anchor379_lines[2].strip()=='OUTSIDE_SHA256|'+pin379
 assert 'pinned_challenges=1|current_challenges=1' in call(binary,'compare',ledger379,anchor379,pin379,a,b)
 ya,sa2=signed_claim('a2',priv_a,a,nonce2);yb,sb2=signed_claim('b2',priv_b,b,nonce2)
 assert 'sequence=2' in append(nonce2,ya,sa2,yb,sb2)
 second=ledger379.read_bytes()
 assert 'pinned_challenges=1|current_challenges=2' in call(binary,'compare',ledger379,anchor379,pin379,a,b)
 append(nonce2,ya,sa2,yb,sb2,ok=False)
 assert ledger379.read_bytes()==second
 nonce3='7'*64
 good,goodsig=signed_claim('good',priv_a,a,nonce3)
 disagreement,disagreesig=signed_claim('conflict',priv_b,b,nonce3,archivepin='0'*64)
 append(nonce3,good,goodsig,disagreement,disagreesig,ok=False)
 correct_b,correct_bsig=signed_claim('correct_b',priv_b,b,nonce3)
 append(nonce3,good,goodsig,correct_b,correct_bsig,kb=fake_pub,ok=False)
 append(nonce3,good,goodsig,d/'missing',correct_bsig,ok=False)
 append(nonce3,good,goodsig,correct_b,d/'missing-sig',ok=False)
 append(nonce3,good,goodsig,correct_b,correct_bsig,manifestpin='0'*64,ok=False)
 append(nonce3,good,goodsig,xb,sb1,ok=False)
 assert second==ledger379.read_bytes()
 # Independently preserved original pin would reject both full rollback and coherent forks.
 ledger379.write_bytes(first.splitlines(keepends=True)[0])
 call(binary,'compare',ledger379,anchor379,pin379,a,b,ok=False)
 original_row=first.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 forged_row=original_row.replace('challenge='+nonce1,'challenge='+'6'*64)
 ledger379.write_bytes((first.decode().splitlines(keepends=True)[0]+forged_row+'|sha256='+sha(forged_row.encode())+'\n').encode())
 assert 'challenges=1' in call(binary,'audit',*frozen)
 call(binary,'compare',ledger379,anchor379,pin379,a,b,ok=False)
 # Under a single owner the expected "outside" pin can also be replaced.
 other=call(binary,'capture',ledger379).splitlines(keepends=True)
 anchor379.write_text(''.join(other[:2]))
 assert 'CALLER_SUPPLIED_UNVERIFIED' in call(binary,'compare',ledger379,anchor379,sha(anchor379.read_bytes()),a,b)
 ledger379.write_bytes(second);anchor379.write_text(''.join(anchor379_lines[:2]))
 assert 'pinned_challenges=1|current_challenges=2' in call(binary,'compare',ledger379,anchor379,pin379,a,b)
 call(binary,'compare',ledger379,anchor379,'0'*64,a,b,ok=False)
 ledger379.write_bytes(second[:-1]);call(binary,'audit',*frozen,ok=False);ledger379.write_bytes(second)
 locking=pathlib.Path(str(ledger379)+'.lock')
 locking.write_text('busy');call(binary,'audit',*frozen,ok=False);locking.unlink()
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-379","persisted_signed_challenges":2,"cryptographic_custodians":2,"cross_process_nonce_replay":"REJECTED","equivocation":"REJECTED","substituted_pubkey":"REJECTED","missing_source":"REJECTED","fixed_pin_rollback":"REJECTED","coherent_fork":"REJECTED","coordinated_outside_pin_replacement":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON379 two custodial commitment sessions, persistent replay, original-pin recovery PASS; independent custody HOLD')
