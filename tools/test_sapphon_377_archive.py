#!/usr/bin/env python3
"""SAPPHON-377 complete frozen signed-response archive and historical fork resistance."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust376,rust375,evidence=sys.argv[1:]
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
 captured=call(binary,'capture',archive,'2',root,enroll,a,b).splitlines(keepends=True)
 assert len(captured)==15
 original=d/'archive377'
 original.write_text(''.join(captured[:-1]))
 expected=sha(original.read_bytes())
 assert captured[-1].strip()=='OUTSIDE_SHA256|'+expected
 args.extend([original,expected])
 def verify(v=args,ok=True):return call(binary,'verify',*v,ok=ok)
 assert 'challenges=2|signature_checks=4' in verify()
 def mutate(p,value):
  before=p.read_bytes();p.write_bytes(value);verify(ok=False);p.write_bytes(before)
 mutate(archive/'000001.a.response',(archive/'000001.a.response').read_bytes().replace(b'challenge='+nonce1.encode(),b'challenge='+('7'*64).encode()))
 mutate(archive/'000001.a.sig',b'0'*64)
 mutate(archive/'000002.b.pub',fake_pub.read_bytes())
 mutate(archive/'000002.a.response',(archive/'000002.a.response').read_bytes().replace(b'decision=HOLD',b'decision=PASS'))
 missing=archive/'000001.b.sig'
 saved=missing.read_bytes();missing.unlink();verify(ok=False);missing.write_bytes(saved)
 # Losing current secret signing keys must not erase original signatures.
 priv_a.unlink();priv_b.unlink()
 assert 'signature_checks=4' in verify()
 changed=args.copy();changed[-1]='0'*64;verify(changed,False)
 changed=args.copy();changed[2]='0'*64;verify(changed,False)
 changed=args.copy();changed[11]='3';verify(changed,False)
 # Full local rollback and correctly rehashed forks contradict original fixed prefix.
 ledger.write_bytes(genesis);verify(ok=False)
 firstrow=one.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 rewrite=firstrow.replace('challenge='+nonce1,'challenge='+'7'*64)
 ledger.write_bytes(genesis+(rewrite+'|sha256='+sha(rewrite.encode())+'\n').encode())
 assert 'challenges=1' in call(rust375,'audit',ledger,root,enroll,a,b)
 verify(ok=False)
 # Replacing the nonce-ledger pin alone cannot replace the signed historical archive.
 newpin=call(rust375,'capture',ledger).splitlines(keepends=True)
 checkpoint.write_text(''.join(newpin[:2]))
 repin=args.copy();repin[2]=sha(checkpoint.read_bytes());verify(repin,False)
 # Controlled archive and both original pins would still be forgeable by a source owner with keys.
 ledger.write_bytes(two);checkpoint.write_text(''.join(lines[:2]))
 assert 'signature_checks=4' in verify()
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-377","complete_historical_challenges":2,"verified_signatures":4,"missing_receipt":"REJECTED","mutated_response":"REJECTED","substituted_public_key":"REJECTED","fixed_manifest":"REJECTED_WHEN_CHANGED","local_rollback":"REJECTED","coherent_fork":"REJECTED","coordinated_all_pins":"NOT_PREVENTED_WITH_KEY_CONTROL","independent_witnesses":0,"decision":"HOLD"}\\n')
print('SAPPHON377 frozen signed nonce archive with four independent signature checks PASS; external custody HOLD')
