#!/usr/bin/env python3
"""SAPPHON-360 two-key signed sessions, stale replay, fork, fixed external pin, rollback."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust359,rust358,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def keys(label):
        priv=d/(label+'.private.pem');pub=d/(label+'.public.pem')
        call('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        call('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    apriv,apub,aid=keys('witness_a')
    bpriv,bpub,bid=keys('witness_b')
    impostor,impostorpub,impostorid=keys('impostor')
    freeze='a'*64;genesis='b'*64;root1='c'*64;root2='d'*64
    root_registry=d/'registry358'
    call(rust358,'init',root_registry,freeze,genesis)
    rootgenesis=root_registry.read_bytes()
    def extend(raw,epoch,old,new,rotation,previous_rotation):
        previous_hash=sha(raw) if epoch==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        body=f'SAPPHON358|1|sequence={epoch}|old_root={old}|new_root={new}|rotation_sha256={rotation}|predecessor_rotation_sha256={previous_rotation}|previous={previous_hash}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    rootone=extend(rootgenesis,1,genesis,root1,'e'*64,'0'*64)
    roottwo=extend(rootone,2,root1,root2,'f'*64,'e'*64)
    def root_anchor(name,raw):
        root_registry.write_bytes(raw)
        lines=call(rust358,'capture',root_registry).splitlines(keepends=True)
        assert len(lines)==3
        p=d/(name+'.anchor358')
        p.write_text(''.join(lines[:2]))
        return p,sha(p.read_bytes())
    anchor1,pin1=root_anchor('first',rootone)
    anchor2,pin2=root_anchor('second',roottwo)
    def sign(name,content,key):
        doc=d/(name+'.receipt')
        sig=d/(name+'.sig')
        doc.write_text(content)
        call('openssl','pkeyutl','-sign','-inkey',key,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    def witness(name,key,identity,challenge,rotations,anchorpin):
        content=f'SAPPHON359WITNESS|1|witness={identity}|challenge={challenge}|rotations={rotations}|anchor_sha256={anchorpin}|genesis_root={genesis}|freeze_sha256={freeze}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign(name,content,key)
    challenge1='1'*64;challenge2='2'*64
    a1,sa1=witness('a1',apriv,aid,challenge1,1,pin1)
    b1,sb1=witness('b1',bpriv,bid,challenge1,1,pin1)
    a2,sa2=witness('a2',apriv,aid,challenge2,2,pin2)
    b2,sb2=witness('b2',bpriv,bid,challenge2,2,pin2)
    ledger=d/'history360'
    context=[ledger,freeze,genesis,aid,bid]
    assert 'INITIALIZED' in call(binary,'init',*context)
    def append(challenge,anchor,pin,ad,asd,bd,bsd,ap=apub,bp=bpub,ok=True):
        return call(binary,'append',*context,rust359,root_registry,anchor,pin,challenge,ad,asd,ap,bd,bsd,bp,rust358,ok=ok)
    root_registry.write_bytes(rootone)
    assert 'sessions=1|rotations=1' in append(challenge1,anchor1,pin1,a1,sa1,b1,sb1)
    state1=ledger.read_bytes()
    append(challenge1,anchor1,pin1,a1,sa1,b1,sb1,ok=False)
    assert ledger.read_bytes()==state1
    # First historical pin stays fixed as newer observations are appended.
    capture=call(binary,'capture',ledger).splitlines(keepends=True)
    assert len(capture)==3
    outside=d/'checkpoint360';outside.write_text(''.join(capture[:2]))
    pinned_digest=sha(outside.read_bytes())
    assert 'pinned_sessions=1|current_sessions=1' in call(binary,'compare',ledger,outside,pinned_digest,aid,bid)
    root_registry.write_bytes(roottwo)
    assert 'sessions=2|rotations=2' in append(challenge2,anchor2,pin2,a2,sa2,b2,sb2)
    state2=ledger.read_bytes()
    assert 'pinned_sessions=1|current_sessions=2' in call(binary,'compare',ledger,outside,pinned_digest,aid,bid)
    append(challenge2,anchor2,pin2,a2,sa2,b2,sb2,ok=False)
    # New valid signatures for a stale highwater do not admit a third session.
    stalea,stalesiga=witness('stalea',apriv,aid,'3'*64,1,pin1)
    staleb,stalesigb=witness('staleb',bpriv,bid,'3'*64,1,pin1)
    root_registry.write_bytes(rootone)
    append('3'*64,anchor1,pin1,stalea,stalesiga,staleb,stalesigb,ok=False)
    root_registry.write_bytes(roottwo)
    # Conflicting valid signatures do not select a winning root.
    conflict,conflictsig=witness('conflict',bpriv,bid,'4'*64,2,'9'*64)
    newa,newasig=witness('newa',apriv,aid,'4'*64,2,pin2)
    append('4'*64,anchor2,pin2,newa,newasig,conflict,conflictsig,ok=False)
    append('4'*64,anchor2,pin2,newa,newasig,b2,sb2,ok=False)
    append('4'*64,anchor2,pin2,newa,newasig,b2,sb2,bp=impostorpub,ok=False)
    assert ledger.read_bytes()==state2
    # A rolled-back local log can remain internally valid, but contradicts the retained highwater.
    ledger.write_bytes(state1.splitlines(keepends=True)[0])
    call(binary,'compare',ledger,outside,pinned_digest,aid,bid,ok=False)
    # A complete rewrite of the first session with recomputed chain digest also fails.
    first=state1.decode().splitlines(keepends=True)[0]
    body=state1.decode().splitlines()[1].rsplit('|sha256=',1)[0].replace(f'challenge={challenge1}',f'challenge={"8"*64}')
    fork=(first+body+'|sha256='+sha(body.encode())+'\n').encode()
    ledger.write_bytes(fork)
    assert 'sessions=1' in call(binary,'audit',*context)
    call(binary,'compare',ledger,outside,pinned_digest,aid,bid,ok=False)
    # The same controller can also repin the outside receipt; this remains unverified custody.
    alt=call(binary,'capture',ledger).splitlines(keepends=True)
    outside.write_text(''.join(alt[:2]))
    assert 'FIXED_PIN_WITNESS_HISTORY_HOLD' in call(binary,'compare',ledger,outside,sha(outside.read_bytes()),aid,bid)
    ledger.write_bytes(state2);outside.write_text(''.join(capture[:2]))
    call(binary,'compare',ledger,outside,'0'*64,aid,bid,ok=False)
    call(binary,'compare',ledger,outside,pinned_digest,bid,aid,ok=False)
    ledger.write_bytes(state2[:-1])
    call(binary,'audit',*context,ok=False)
    ledger.write_bytes(state2)
    lock=pathlib.Path(str(ledger)+'.lock')
    lock.write_text('busy')
    call(binary,'audit',*context,ok=False)
    lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-360","native_signed_witness_sessions":2,"repeated_challenge":"REJECTED","historical_fork":"REJECTED","outside_fixed_pin_rollback":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON360 cross-session signed-witness continuity and fixed-pin rollback PASS; custody HOLD')
