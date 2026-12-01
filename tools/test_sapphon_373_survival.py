#!/usr/bin/env python3
"""SAPPHON-373 frozen complete archive integrity, re-verification, compromised signing keys."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust372,rust371,evidence=sys.argv[1:]
def sha(x):return hashlib.sha256(x).hexdigest()
def call(*args,ok=True):
 p=subprocess.run([str(v) for v in args],capture_output=True,text=True)
 assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout
with tempfile.TemporaryDirectory() as temp:
 d=pathlib.Path(temp);arch=d/'archive';arch.mkdir()
 def key(name):
  private=d/(name+'.priv.pem');pub=d/(name+'.pub.pem')
  call('openssl','genpkey','-algorithm','Ed25519','-out',private)
  call('openssl','pkey','-in',private,'-pubout','-out',pub)
  return private,pub,sha(pub.read_bytes())
 ka,pa,a=key('original_a')
 kb,pb,b=key('original_b')
 attacker,attackerpub,attackerpin=key('current_compromised_controller')
 root='a'*64;enrollment='b'*64
 hist=d/'history371';call(rust371,'init',hist,root,enrollment,a,b)
 genesis=hist.read_bytes()
 def store(i,epoch,nonce,cp,priv_a=ka,priv_b=kb):
  out=[]
  for role,private,public,pin in [('a',priv_a,pa,a),('b',priv_b,pb,b)]:
   raw=f'SAPPHON370FINALITY|1|custodian={pin}|challenge={nonce}|epochs={epoch}|anchor369_sha256={cp}|root={root}|enrollment367={enrollment}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
   doc=arch/f'{i:06}.{role}.receipt';sig=arch/f'{i:06}.{role}.sig';pub=arch/f'{i:06}.{role}.pub'
   doc.write_text(raw);pub.write_bytes(public.read_bytes())
   call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
   out.append(sha(doc.read_bytes()))
  return out
 def append(prev,i,epoch,nonce,cp,ha,hb):
  prior=sha(prev) if i==1 else prev.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
  body=f'SAPPHON371|1|sequence={i}|epochs={epoch}|challenge={nonce}|checkpoint369_sha256={cp}|claim_a_sha256={ha}|claim_b_sha256={hb}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
  return prev+(body+'|sha256='+sha(body.encode())+'\n').encode()
 nonce1='c'*64;cp1='d'*64;ha1,hb1=store(1,1,nonce1,cp1)
 one=append(genesis,1,1,nonce1,cp1,ha1,hb1);hist.write_bytes(one)
 cp=d/'anchor371';frozen=call(rust371,'capture',hist).splitlines(keepends=True);assert len(frozen)==3
 cp.write_text(''.join(frozen[:2]));pin371=sha(cp.read_bytes())
 nonce2='e'*64;cp2='f'*64;ha2,hb2=store(2,2,nonce2,cp2)
 two=append(one,2,2,nonce2,cp2,ha2,hb2);hist.write_bytes(two)
 captured=call(binary,'capture',arch,'2',root,enrollment,a,b).splitlines(keepends=True)
 assert len(captured)==15,captured
 manifest=d/'frozen373';manifest.write_text(''.join(captured[:-1]))
 pin373=sha(manifest.read_bytes())
 assert captured[-1].strip()=='OUTSIDE_SHA256|'+pin373
 args=[hist,cp,pin371,root,enrollment,a,b,rust372,rust371,arch,'2',manifest,pin373]
 def verify(values=args,ok=True):return call(binary,'verify',*values,ok=ok)
 assert 'verified_signatures=4' in verify()
 def tamper(p,new):
  old=p.read_bytes();p.write_bytes(new);verify(ok=False);p.write_bytes(old)
 tamper(arch/'000001.a.sig',b'0'*64)
 tamper(arch/'000002.b.pub',attackerpub.read_bytes())
 tamper(arch/'000001.b.receipt',(arch/'000001.b.receipt').read_bytes().replace(b'epochs=1',b'epochs=2'))
 old=arch/'000001.a.receipt';raw=old.read_bytes();old.unlink();verify(ok=False);old.write_bytes(raw)
 altered=args.copy();altered[-1]='0'*64;verify(altered,False)
 altered=args.copy();altered[2]='0'*64;verify(altered,False)
 altered=args.copy();altered[10]='3';verify(altered,False)
 # When original private keys are considered compromised, new signatures cannot rewrite the old manifest.
 altered_contents=(arch/'000001.a.receipt').read_bytes().replace(b'challenge='+nonce1.encode(),b'challenge='+('9'*64).encode())
 tamper(arch/'000001.a.receipt',altered_contents)
 # Source-owned rollback is refused by original externally pinned history and archive.
 hist.write_bytes(genesis);verify(ok=False)
 hist.write_bytes(two)
 # Recreate an entirely coherent alternate source-owned world and replace BOTH expected pins.
 other_nonce='9'*64;other_a,other_b=store(1,1,other_nonce,cp1)
 alternate_one=append(genesis,1,1,other_nonce,cp1,other_a,other_b)
 hist.write_bytes(alternate_one)
 new_hist=call(rust371,'capture',hist).splitlines(keepends=True)
 cp.write_text(''.join(new_hist[:2]))
 new_manifest=call(binary,'capture',arch,'1',root,enrollment,a,b).splitlines(keepends=True)
 manifest.write_text(''.join(new_manifest[:-1]))
 attack=args.copy();attack[2]=sha(cp.read_bytes());attack[10]='1';attack[-1]=sha(manifest.read_bytes())
 assert 'verified_signatures=2' in verify(attack)
 verify(ok=False) # original pins cannot be used against rewritten branch
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-373","original_archived_epochs":2,"reverified_original_signatures":4,"missing_receipt":"REJECTED","altered_receipt":"REJECTED","substituted_key":"REJECTED","frozen_archive_pin":"REJECTED_WHEN_CHANGED","coordinated_repin":"NOT_PREVENTED","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON373 original archive manifest, signatures, fixed checkpoint and compromise challenges PASS; external custody HOLD')
