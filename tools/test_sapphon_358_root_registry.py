#!/usr/bin/env python3
"""SAPPHON-358 real dual-signed native 357 succession, registry replay and checkpoint fork tests."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,predecessor,evidence=sys.argv[1:]
ZERO='0'*64
def sha(b):return hashlib.sha256(b).hexdigest()
def command(*args,ok=True):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        command('openssl','genpkey','-algorithm','Ed25519','-out',private)
        command('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    key0,pub0,root0=key('root0')
    key1,pub1,root1=key('root1')
    key2,pub2,root2=key('root2')
    fakekey,fakepub,fakeroot=key('fake')
    freeze='a'*64;challenge1='b'*64;challenge2='c'*64
    registry=d/'registry358'
    def sign(file,private,name):
        sig=d/(name+'.sig')
        command('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',file,'-out',sig)
        return sig
    def rotation(name,old,new,oldkey,newkey,oldpub,newpub,nonce,epoch,predecessor):
        delegation=d/(name+'.delegation356')
        delegation.write_text(f'SAPPHON356DELEGATE|1|root={old}|custodian={"d"*64}|challenge={nonce}|minimum_sessions=1|enrollment_sha256={"e"*64}|root_authority=CALLER_PINNED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
        retrieval=d/(name+'.retrieval356')
        retrieval.write_text(f'SAPPHON356RETRIEVE|1|custodian={"d"*64}|challenge={nonce}|sessions=1|delivery_sha256={"f"*64}|anchor_sha256={"1"*64}|delegation_sha256={sha(delegation.read_bytes())}|enrollment_sha256={"e"*64}|channel=FILE_FIXTURE_UNVERIFIED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
        doc=d/(name+'.rotation357')
        doc.write_text(f'SAPPHON357ROTATE|1|old_root={old}|new_root={new}|challenge={nonce}|epoch={epoch}|predecessor_rotation_sha256={predecessor}|delegation356_sha256={sha(delegation.read_bytes())}|retrieval356_sha256={sha(retrieval.read_bytes())}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
        osig=sign(doc,oldkey,name+'.old')
        nsig=sign(doc,newkey,name+'.new')
        return [registry,freeze,root0,predecessor_binary,doc,osig,nsig,oldpub,old,newpub,new,sha(doc.read_bytes()),nonce,str(epoch),predecessor,delegation,retrieval]
    predecessor_binary=predecessor
    assert 'INITIALIZED' in command(binary,'init',registry,freeze,root0)
    assert 'rotations=0' in command(binary,'audit',registry,freeze,root0)
    first=rotation('one',root0,root1,key0,key1,pub0,pub1,challenge1,1,ZERO)
    assert 'SOURCE_OWNED_RECORDED|rotations=1' in command(binary,'append',*first)
    state1=registry.read_bytes()
    assert 'active_root='+root1 in command(binary,'audit',registry,freeze,root0)
    receipt=d/'pin358'
    captured=command(binary,'capture',registry).splitlines(keepends=True)
    assert len(captured)==3
    receipt.write_text(''.join(captured[:2]))
    pin=captured[2].split('|',1)[1].strip()
    assert sha(receipt.read_bytes())==pin
    assert 'pinned_rotations=1|current_rotations=1' in command(binary,'compare',registry,receipt,pin,root0)
    command(binary,'append',*first,ok=False)
    assert registry.read_bytes()==state1
    second=rotation('two',root1,root2,key1,key2,pub1,pub2,challenge2,2,first[11])
    assert 'SOURCE_OWNED_RECORDED|rotations=2' in command(binary,'append',*second)
    state2=registry.read_bytes()
    assert 'pinned_rotations=1|current_rotations=2' in command(binary,'compare',registry,receipt,pin,root0)
    # Previously retired root cannot be resurrected even with valid Ed25519 signatures.
    resurrection=rotation('resurrect',root2,root0,key2,key0,pub2,pub0,'3'*64,3,second[11])
    command(binary,'append',*resurrection,ok=False)
    # A stale historical predecessor cannot reuse the earlier chain head.
    changed=second.copy();changed[14]=ZERO
    command(binary,'append',*changed,ok=False)
    # Arbitrary substitute signatures do not authorize succession.
    changed=second.copy();changed[5]=sign(second[4],fakekey,'fake')
    command(binary,'append',*changed,ok=False)
    # Wholly rolled-back local history is valid by itself; its outside anchor exposes rollback.
    registry.write_bytes(state1)
    assert 'rotations=1' in command(binary,'audit',registry,freeze,root0)
    registry.write_bytes(state1.splitlines(keepends=True)[0])
    command(binary,'compare',registry,receipt,pin,root0,ok=False)
    # Rewritten but internally hash-consistent branch is rejected against fixed pin.
    registry.write_bytes(state1)
    fork=d/'fork'
    # Keep genesis and build alternative first rotation via a fresh local registry.
    registry.write_bytes(state1.splitlines(keepends=True)[0])
    forged=rotation('forked',root0,fakeroot,key0,fakekey,pub0,fakepub,'4'*64,1,ZERO)
    assert 'SOURCE_OWNED_RECORDED' in command(binary,'append',*forged)
    command(binary,'compare',registry,receipt,pin,root0,ok=False)
    # A controller who can replace pin too can manufacture a self-consistent alternate history.
    forged_capture=command(binary,'capture',registry).splitlines(keepends=True)
    receipt.write_text(''.join(forged_capture[:2]))
    assert 'CALLER_SUPPLIED_UNVERIFIED' in command(binary,'compare',registry,receipt,sha(receipt.read_bytes()),root0)
    registry.write_bytes(state2);receipt.write_text(''.join(captured[:2]))
    command(binary,'compare',registry,receipt,'0'*64,root0,ok=False)
    command(binary,'compare',registry,receipt,pin,root1,ok=False)
    registry.write_bytes(state2[:-1])
    command(binary,'audit',registry,freeze,root0,ok=False)
    registry.write_bytes(state2)
    lock=pathlib.Path(str(registry)+'.lock')
    lock.write_text('busy')
    command(binary,'audit',registry,freeze,root0,ok=False)
    lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-358","native_357_dual_signed_rotations":2,"retired_root_resurrection":"REJECTED","fixed_pin_rollback":"REJECTED","coordinated_repin":"NOT_PREVENTED_WITH_CALLER_REPLACED_PIN","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON358 native root registry, retiree rejection, fixed-pin rollback PASS; independent custody HOLD')
