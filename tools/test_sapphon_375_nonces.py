#!/usr/bin/env python3
"""SAPPHON-375 signed challenges survive restart; persistent replay and rollback HOLD."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust374,rust373,rust372,rust371,evidence=sys.argv[1:]
def sha(v):return hashlib.sha256(v).hexdigest()
def cmd(*args,ok=True):
 p=subprocess.run([str(x) for x in args],text=True,capture_output=True)
 assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
 return p.stdout
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);archive=d/'archive';archive.mkdir()
 def key(label):
  priv=d/(label+'.private.pem');pub=d/(label+'.public.pem')
  cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
  cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
  return priv,pub,sha(pub.read_bytes())
 ka,pa,a=key('custodian_a');kb,pb,b=key('custodian_b');ki,pi,impostor=key('impostor')
 root='a'*64;enroll='b'*64
 history=d/'history371';cmd(rust371,'init',history,root,enroll,a,b)
 genesis=history.read_bytes()
 historic_nonce='c'*64;historic_anchor='d'*64
 commits=[]
 for role,private,pub,pin in [('a',ka,pa,a),('b',kb,pb,b)]:
  content=f'SAPPHON370FINALITY|1|custodian={pin}|challenge={historic_nonce}|epochs=1|anchor369_sha256={historic_anchor}|root={root}|enrollment367={enroll}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc=archive/f'000001.{role}.receipt';sig=archive/f'000001.{role}.sig'
  doc.write_text(content);(archive/f'000001.{role}.pub').write_bytes(pub.read_bytes())
  cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
  commits.append(sha(doc.read_bytes()))
 body=f'SAPPHON371|1|sequence=1|epochs=1|challenge={historic_nonce}|checkpoint369_sha256={historic_anchor}|claim_a_sha256={commits[0]}|claim_b_sha256={commits[1]}|previous={sha(genesis)}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
 history.write_bytes(genesis+(body+'|sha256='+sha(body.encode())+'\n').encode())
 cap=cmd(rust371,'capture',history).splitlines(keepends=True);assert len(cap)==3
 hcp=d/'history371_checkpoint';hcp.write_text(''.join(cap[:2]))
 hpin=sha(hcp.read_bytes())
 manifest_cap=cmd(rust373,'capture',archive,'1',root,enroll,a,b).splitlines(keepends=True)
 assert len(manifest_cap)==9
 manifest=d/'archive373_manifest';manifest.write_text(''.join(manifest_cap[:-1]))
 mpin=sha(manifest.read_bytes());assert manifest_cap[-1].strip()==f'OUTSIDE_SHA256|{mpin}'
 ledger=d/'ledger375'
 fixed=[ledger,root,enroll,a,b]
 assert 'INITIALIZED' in cmd(binary,'init',*fixed)
 def response(name,private,pin,nonce,archivepin=mpin):
  doc=d/(name+'.response');sig=d/(name+'.sig')
  payload=f'SAPPHON374CUSTODY|1|custodian={pin}|challenge={nonce}|archive373_sha256={archivepin}|anchor371_sha256={hpin}|root={root}|enrollment367={enroll}|records=1|retention=CLAIMED_NOT_INDEPENDENTLY_VERIFIED|transport=LOCAL_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
  doc.write_text(payload)
  cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
  return doc,sig
 def record(nonce,da,sa,db,sb,keya=pa,keyb=pb,ok=True,archivepin=mpin):
  return cmd(binary,'record',*fixed,rust374,rust373,rust372,rust371,history,hcp,hpin,archive,'1',manifest,archivepin,nonce,da,sa,keya,db,sb,keyb,ok=ok)
 nonce1='1'*64;nonce2='2'*64
 r1a,s1a=response('a1',ka,a,nonce1);r1b,s1b=response('b1',kb,b,nonce1)
 assert 'sequence=1' in record(nonce1,r1a,s1a,r1b,s1b)
 state1=ledger.read_bytes()
 # This is a new OS process on every command: replay across invocation is rejected.
 record(nonce1,r1a,s1a,r1b,s1b,ok=False)
 assert ledger.read_bytes()==state1
 capture=cmd(binary,'capture',ledger).splitlines(keepends=True);assert len(capture)==3
 cp=d/'first_challenge_checkpoint';cp.write_text(''.join(capture[:2]))
 fixedpin=sha(cp.read_bytes())
 assert 'pinned_challenges=1|current_challenges=1' in cmd(binary,'compare',ledger,cp,fixedpin,a,b)
 r2a,s2a=response('a2',ka,a,nonce2);r2b,s2b=response('b2',kb,b,nonce2)
 assert 'sequence=2' in record(nonce2,r2a,s2a,r2b,s2b)
 state2=ledger.read_bytes()
 assert 'pinned_challenges=1|current_challenges=2' in cmd(binary,'compare',ledger,cp,fixedpin,a,b)
 record(nonce2,r2a,s2a,r2b,s2b,ok=False)
 # Conflicting authentic custody claims are rejected rather than selecting a winner.
 conflicting,conflictsig=response('conflict',kb,b,'3'*64,'9'*64)
 good,goodsig=response('good',ka,a,'3'*64)
 record('3'*64,good,goodsig,conflicting,conflictsig,ok=False)
 record('3'*64,good,goodsig,r2b,s2b,keyb=pi,ok=False)
 # Absent and altered original signatures, wrong manifest pin, and wrong nonce fail.
 record('3'*64,good,goodsig,d/'missing',s2b,ok=False)
 record('3'*64,good,goodsig,r2b,d/'missing-sig',ok=False)
 record('3'*64,good,goodsig,r2b,s2b,ok=False)
 record(nonce2,r2a,s2a,r2b,s2b,ok=False,archivepin='0'*64)
 assert ledger.read_bytes()==state2
 # Complete rollback and a coherent local replacement are detected with fixed original pin.
 ledger.write_bytes(state1.splitlines(keepends=True)[0])
 cmd(binary,'compare',ledger,cp,fixedpin,a,b,ok=False)
 header=state1.decode().splitlines(keepends=True)[0]
 oldbody=state1.decode().splitlines()[1].rsplit('|sha256=',1)[0]
 newbody=oldbody.replace('challenge='+nonce1,'challenge='+'4'*64)
 ledger.write_bytes((header+newbody+'|sha256='+sha(newbody.encode())+'\n').encode())
 assert 'challenges=1' in cmd(binary,'audit',*fixed)
 cmd(binary,'compare',ledger,cp,fixedpin,a,b,ok=False)
 # If the attacker can rewrite the original expected pin, alternate history is accepted locally.
 alternate=cmd(binary,'capture',ledger).splitlines(keepends=True)
 cp.write_text(''.join(alternate[:2]))
 assert 'CALLER_SUPPLIED_UNVERIFIED' in cmd(binary,'compare',ledger,cp,sha(cp.read_bytes()),a,b)
 ledger.write_bytes(state2);cp.write_text(''.join(capture[:2]))
 cmd(binary,'compare',ledger,cp,'0'*64,a,b,ok=False)
 ledger.write_bytes(state2[:-1]);cmd(binary,'audit',*fixed,ok=False)
 ledger.write_bytes(state2)
 lock=pathlib.Path(str(ledger)+'.lock')
 lock.write_text('busy');cmd(binary,'audit',*fixed,ok=False);lock.unlink()
 pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
 pathlib.Path(evidence).write_text('{"phase":"SAPPHON-375","authenticated_challenge_sessions":2,"ed25519_custodians":2,"persistent_nonce_replay":"REJECTED","conflicting_custodian_claim":"REJECTED","missing_source":"REJECTED","fixed_pin_rollback":"REJECTED","coherent_fork":"REJECTED","coordinated_full_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON375 two authenticated challenge sessions, persistent nonce replay and frozen checkpoint tests PASS; independent custody HOLD')
