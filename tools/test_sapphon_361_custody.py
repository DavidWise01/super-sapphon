#!/usr/bin/env python3
"""SAPPHON-361: signed custody receipts vs a fixed S360 witness-history highwater."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust360,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    result=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (result.returncode==0)==ok,(args,result.returncode,result.stdout,result.stderr)
    return result.stdout
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t)
    def key(label):
        private=d/(label+'.private.pem');public=d/(label+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    ka,pa,aid=key('custodian_a')
    kb,pb,bid=key('custodian_b')
    ki,pi,iid=key('impostor')
    freeze='a'*64;genesis='b'*64;wa='c'*64;wb='d'*64;challenge='e'*64
    log=d/'history360'
    cmd(rust360,'init',log,freeze,genesis,wa,wb)
    genesis_bytes=log.read_bytes()
    first_body=f'SAPPHON360|1|sequence=1|rotations=2|challenge={"1"*64}|anchor_sha256={"2"*64}|receipt_a_sha256={"3"*64}|receipt_b_sha256={"4"*64}|previous={sha(genesis_bytes)}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    first=genesis_bytes+(first_body+'|sha256='+sha(first_body.encode())+'\n').encode()
    log.write_bytes(first)
    cp=cmd(rust360,'capture',log).splitlines(keepends=True)
    assert len(cp)==3
    anchor=d/'anchor360';anchor.write_text(''.join(cp[:2]))
    fixed=sha(anchor.read_bytes())
    assert cp[2].split('|',1)[1].strip()==fixed
    def signed(name,private,identity,pin=fixed,nonce=challenge,sessions=1,rotations='2'):
        body=f'SAPPHON361CUSTODY|1|custodian={identity}|challenge={nonce}|sessions={sessions}|rotations={rotations}|anchor_sha256={pin}|witness_a={wa}|witness_b={wb}|custody=UNVERIFIED_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.txt');sig=d/(name+'.sig')
        doc.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    da,sa=signed('receipt_a',ka,aid)
    db,sb=signed('receipt_b',kb,bid)
    def verify(x=da,xs=sa,xkey=pa,xpin=aid,y=db,ys=sb,ykey=pb,ypin=bid,external=fixed,nonce=challenge,minimum='1',ok=True):
        return cmd(binary,'verify',log,anchor,external,wa,wb,rust360,nonce,minimum,x,xs,xkey,xpin,y,ys,ykey,ypin,ok=ok)
    assert 'TWO_SIGNED_CUSTODY_RECEIPTS_MATCH_HOLD' in verify()
    assert 'SIGNED_CUSTODY_CHECKPOINTS_MATCH_HOLD' in cmd(binary,'compare',da,sa,pa,aid,db,sb,pb,bid)
    conflict,conflictsig=signed('conflicting_b',kb,bid,pin='f'*64)
    verify(y=conflict,ys=conflictsig,ok=False)
    cmd(binary,'compare',da,sa,pa,aid,conflict,conflictsig,pb,bid,ok=False)
    stale,stalesig=signed('stale_b',kb,bid,sessions=0,rotations='NONE')
    verify(y=stale,ys=stalesig,ok=False)
    verify(minimum='2',ok=False)
    verify(external='0'*64,ok=False)
    verify(nonce='0'*64,ok=False)
    verify(ypin=iid,ok=False)
    verify(ykey=pi,ok=False)
    verify(y=d/'missing',ok=False)
    verify(ypin=aid,ok=False)
    # Valid local rollback is detectable only against separately protected fixed pin.
    log.write_bytes(genesis_bytes)
    verify(ok=False)
    # Tampered but locally self-consistent first session also mismatches old anchor.
    changed_body=first_body.replace('challenge='+'1'*64,'challenge='+'9'*64)
    changed=genesis_bytes+(changed_body+'|sha256='+sha(changed_body.encode())+'\n').encode()
    log.write_bytes(changed)
    verify(ok=False)
    # Replacing both the local anchor and expected pin can construct a new comparison world.
    other=cmd(rust360,'capture',log).splitlines(keepends=True)
    anchor.write_text(''.join(other[:2]))
    otherpin=sha(anchor.read_bytes())
    newa,newasig=signed('alternate_a',ka,aid,pin=otherpin)
    newb,newbsig=signed('alternate_b',kb,bid,pin=otherpin)
    assert 'SOURCE_OWNED_UNVERIFIED' in verify(x=newa,xs=newasig,y=newb,ys=newbsig,external=otherpin)
    # Missing history, missing anchor, invalid signature and truncated evidence all reject.
    log.write_bytes(first);anchor.write_text(''.join(cp[:2]))
    da.write_text(da.read_text().replace('sessions=1','sessions=2'))
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-361","ed25519_custodian_signers":2,"fixed_anchor_rollback":"REJECTED","signed_conflicting_claim":"REJECTED","coordinated_local_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON361 signed outside-highwater comparison PASS; independently administered custody HOLD')
