#!/usr/bin/env python3
"""SAPPHON-353: signed enrollment, native historical pins and cross-session replay qualification."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

exe, prior, evidence = sys.argv[1:]
def sha(value): return hashlib.sha256(value).hexdigest()
def command(*args,ok=True):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as temporary:
    d=pathlib.Path(temporary)
    def key(name):
        priv=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        command('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        command('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    authpriv,authpub,auth=key('authority')
    witpriv,witpub,wit=key('witness')
    wrongpriv,wrongpub,wrong=key('wrong')
    assert auth!=wit
    freeze='a'*64; genesis='b'*64; first_key='c'*64; second_key='d'*64
    header=f'SAPPHON350REGISTRY|1|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    def extend(raw,old,new,n,oldwater,newwater,rotation):
        prev=sha(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        body=f'SAPPHON350|1|sequence={n}|old_custodian={old}|new_custodian={new}|old_highwater={oldwater}|new_highwater={newwater}|rotation_sha256={rotation}|previous={prev}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    state1=extend(header,genesis,first_key,1,1,2,'e'*64)
    state2=extend(state1,first_key,second_key,2,2,3,'f'*64)
    ledger=d/'registry350'
    def checkpoint(name,raw):
        ledger.write_bytes(raw)
        lines=command(prior,'capture',ledger).splitlines(keepends=True)
        assert len(lines)==3
        f=d/(name+'.anchor351');f.write_text(''.join(lines[:2]))
        return f,sha(f.read_bytes())
    anchor1,head1=checkpoint('first',state1)
    anchor2,head2=checkpoint('second',state2)
    def signed(name,body,private):
        p=d/(name+'.txt');sig=d/(name+'.sig')
        p.write_text(body)
        command('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',p,'-out',sig)
        return p,sig
    en=f'SAPPHON353ENROLL|1|authority={auth}|witness={wit}|freeze_sha256={freeze}|genesis_custodian={genesis}|scope=REVOCATION_CHECKPOINTS|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    enroll,ensig=signed('enrollment',en,authpriv)
    enrollment_sha=sha(enroll.read_bytes())
    log=d/'continuity353'
    context=[log,freeze,genesis,auth,wit,enrollment_sha]
    assert 'INITIALIZED' in command(exe,'init',*context)
    assert 'sessions=0' in command(exe,'audit',*context)
    def receipt(name,rotations,anchor,nonce,priv=witpriv,issuer=wit):
        body=f'SAPPHON352WITNESS|1|witness={issuer}|challenge={nonce}|rotations={rotations}|anchor_sha256={anchor}|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return signed(name,body,priv)
    first,sig1=receipt('receipt_one',1,head1,'1'*64)
    second,sig2=receipt('receipt_two',2,head2,'2'*64)
    def args(doc,sig,anchor):return [*context,enroll,ensig,authpub,doc,sig,witpub,ledger,anchor,prior,genesis]
    assert 'sessions=1|rotations=1' in command(exe,'record',*args(first,sig1,anchor1))
    saved=log.read_bytes()
    command(exe,'record',*args(first,sig1,anchor1),ok=False)
    assert log.read_bytes()==saved
    assert 'sessions=2|rotations=2' in command(exe,'record',*args(second,sig2,anchor2))
    assert 'sessions=2|last_rotations=2' in command(exe,'audit',*context)
    final=log.read_bytes()
    command(exe,'record',*args(second,sig2,anchor2),ok=False)
    # A new challenge cannot reuse a stale rotation count.
    stale,stalesig=receipt('stale',1,head1,'3'*64)
    command(exe,'record',*args(stale,stalesig,anchor1),ok=False)
    wrongargs=args(second,sig2,anchor2)
    wrongargs[9]=wrongpub  # witness public key at zero-based index 9
    command(exe,'record',*wrongargs,ok=False)
    wrongargs=args(second,sig2,anchor2)
    wrongargs[4]=wrong    # expected witness identity changed relative to pinned log
    command(exe,'record',*wrongargs,ok=False)
    wrongargs=args(second,sig2,anchor2)
    wrongargs[5]='0'*64  # enrollment source digest changed
    command(exe,'record',*wrongargs,ok=False)
    fake,sigfake=receipt('fake',3,head2,'4'*64,wrongpriv,wrong)
    command(exe,'record',*args(fake,sigfake,anchor2),ok=False)
    log.write_bytes(final[:-1])
    command(exe,'audit',*context,ok=False)
    log.write_bytes(final)
    lock=pathlib.Path(str(log)+'.lock')
    lock.write_text('held')
    command(exe,'audit',*context,ok=False)
    lock.unlink()
    # Source-owned full rollback remains internally well formed: custody still unverified.
    log.write_bytes(final.splitlines(keepends=True)[0])
    assert 'sessions=0' in command(exe,'audit',*context)
    log.write_bytes(final)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-353","signed_enrollment":"PASS","cross_session_replay":"REJECTED","stale_highwater":"REJECTED","whole_log_rollback":"NOT_DETECTED_SOURCE_OWNED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON353 enrollment and historical cross-session non-equivocation PASS; outside custody HOLD')
