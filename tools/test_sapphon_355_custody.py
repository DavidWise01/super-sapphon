#!/usr/bin/env python3
"""Signed SAPPHON-354 continuity checkpoints; missing, stale and equivocation negatives."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,predecessor,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*args,ok=True):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    priv=d/'custodian.private.pem';pub=d/'custodian.public.pem'
    call('openssl','genpkey','-algorithm','Ed25519','-out',priv)
    call('openssl','pkey','-in',priv,'-pubout','-out',pub)
    keypin=sha(pub.read_bytes())
    freeze='a'*64;genesis='b'*64;authority='c'*64;witness='d'*64;enrollment='e'*64;challenge='f'*64
    head=f'SAPPHON353LOG|1|freeze_sha256={freeze}|genesis_custodian={genesis}|authority={authority}|witness={witness}|enrollment_sha256={enrollment}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    body=f'SAPPHON353|1|sequence=1|rotations=3|challenge={"1"*64}|anchor_sha256={"2"*64}|previous={sha(head)}|enrollment_sha256={enrollment}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    one=head+(body+'|sha256='+sha(body.encode())+'\n').encode()
    log=d/'witness.log';log.write_bytes(one)
    parts=call(predecessor,'capture',log).splitlines(keepends=True)
    assert len(parts)==3
    anchor=d/'anchor354';anchor.write_text(''.join(parts[:2]))
    anchorhash=sha(anchor.read_bytes())
    def signed(name,digest=anchorhash,nonce=challenge,count=1):
        payload=f'SAPPHON355DELIVERY|1|custodian={keypin}|challenge={nonce}|sessions={count}|anchor_sha256={digest}|enrollment_sha256={enrollment}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        p=d/(name+'.txt');sig=d/(name+'.sig')
        p.write_text(payload)
        call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',p,'-out',sig)
        return p,sig
    receipt,sig=signed('delivery')
    def verify(doc=receipt,signature=sig,key=pub,pin=keypin,nonce=challenge,minimum='1',enroll=enrollment,ok=True):
        return call(binary,'verify',log,anchor,doc,signature,key,pin,nonce,minimum,enroll,predecessor,ok=ok)
    assert 'SIGNED_CUSTODIAN_ANCHOR_HOLD' in verify()
    assert 'NO_CONFLICT_OBSERVED_HOLD' in call(binary,'compare',receipt,sig,receipt,sig,pub,keypin)
    verify(minimum='2',ok=False)
    verify(nonce='0'*64,ok=False)
    verify(pin='0'*64,ok=False)
    verify(enroll='0'*64,ok=False)
    verify(doc=d/'missing',ok=False)
    conflict,conflictsig=signed('conflicting','3'*64)
    verify(doc=conflict,signature=conflictsig,ok=False)
    call(binary,'compare',receipt,sig,conflict,conflictsig,pub,keypin,ok=False)
    stale,stalesig=signed('stale',anchorhash,challenge,0)
    verify(doc=stale,signature=stalesig,ok=False)
    call(binary,'compare',receipt,sig,stale,stalesig,pub,keypin,ok=False)
    receipt.write_text(receipt.read_text().replace('sessions=1','sessions=2'))
    verify(ok=False)
    receipt,sig=signed('delivery')
    log.write_bytes(head)
    verify(ok=False)
    log.write_bytes(one)
    anchor.write_bytes(anchor.read_bytes()[:-1])
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-355","real_ed25519":"PASS","signed_checkpoint":"PASS","missing_stale_equivocation":"REJECTED","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-355 signed custodian checkpoint and contradictory-history tests PASS; external custody HOLD')
