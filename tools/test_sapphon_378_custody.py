#!/usr/bin/env python3
"""SAPPHON-378 signed external-custody assertions: source-owned key and pin limitations."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust377,rust376,rust375,evidence=sys.argv[1:]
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
 challenge='9'*64
 def sign(name,private,who,cpin=fixedpin,apin=expected,nonce=challenge,count=2):
  text=f'SAPPHON378CUSTODY|1|custodian={who}|challenge={nonce}|pin375={cpin}|pin377={apin}|root={root}|enrollment367={enroll}|records={count}|retention=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc=d/(name+'.claim');sig=d/(name+'.sig')
  doc.write_text(text)
  call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
  return doc,sig
 x,xs=sign('custodian_a',priv_a,a)
 y,ys=sign('custodian_b',priv_b,b)
 args=[ledger,checkpoint,fixedpin,root,enroll,a,b,rust377,rust376,rust375,archive,'2',original,expected,challenge,x,xs,pub_a,y,ys,pub_b]
 def verify(v=args,ok=True):return call(binary,'verify',*v,ok=ok)
 assert 'SIGNED_PROTECTED_COMMITMENT_CHALLENGE_HOLD' in verify()
 def changed(index,value):
  v=args.copy();v[index]=value;verify(v,False)
 changed(2,'0'*64)
 changed(13,'0'*64)
 changed(14,'0'*64)
 changed(17,fake_pub)
 changed(20,fake_pub)
 changed(15,d/'missing-custodian')
 changed(16,d/'missing-signature')
 changed(18,d/'missing-other-custodian')
 changed(19,d/'missing-other-signature')
 changed(11,'3')
 changed(18,x) # same custodian presented twice
 conflict,conflict_sig=sign('disagreement',priv_b,b,apin='8'*64)
 v=args.copy();v[18]=conflict;v[19]=conflict_sig;verify(v,False)
 stale,stale_sig=sign('stale',priv_b,b,nonce='7'*64)
 v=args.copy();v[18]=stale;v[19]=stale_sig;verify(v,False)
 def mutate(path,value):
  old=path.read_bytes();path.write_bytes(value);verify(ok=False);path.write_bytes(old)
 mutate(archive/'000001.a.sig',b'0'*64)
 mutate(archive/'000002.b.pub',fake_pub.read_bytes())
 mutate(archive/'000001.a.response',(archive/'000001.a.response').read_bytes().replace(b'decision=HOLD',b'decision=PASS'))
 mutate(original,original.read_bytes().replace(b'watermark=.dlw',b'watermark=.bad',1))
 ledger.write_bytes(genesis);verify(ok=False)
 ledger.write_bytes(two)
 assert 'cryptographic_custodians=2' in verify()
 # If one controller re-pins history, archive, and signed claims, no independent custody is proved.
 # Here a changed original pin is rejected while the original claim and archive stay frozen.
 changed(2,'f'*64)
 priv_a.unlink();priv_b.unlink()
 assert 'cryptographic_custodians=2' in verify()
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-378","historical_records":2,"source_owned_signers":2,"signed_agreement":"PASS","conflicting_signed_claim":"REJECTED","missing_custodian":"REJECTED","substituted_key":"REJECTED","original_pin_change":"REJECTED","archive_rewrite":"REJECTED","current_key_loss":"VERIFICATION_SURVIVES","coordinated_full_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON378 two authenticated custodial assertions and historical archival verification PASS; independent custody HOLD')
