#!/usr/bin/env python3
"""SAPPHON-363 two genuine root-signed revocations, retired reuse, fixed history and repinning."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    rootpriv,rootpub,root=key('root')
    otherpriv,otherpub,other=key('other')
    _,_,a=key('custodian_a')
    _,_,b=key('custodian_b')
    assert len({root,other,a,b})==4
    enrollment='a'*64
    registry=d/'revocations363'
    common=[registry,root,enrollment,a,b]
    assert 'INITIALIZED' in cmd(binary,'init',*common)
    start=registry.read_bytes()
    assert 'NOT_OBSERVED_NOT_PROVEN_ACTIVE' in cmd(binary,'status',*common,a)
    def signed(name,victim,challenge,epoch,private=rootpriv,claimed_root=root):
        text=f'SAPPHON362REVOKE|1|root={claimed_root}|custodian={victim}|enrollment_sha256={enrollment}|challenge={challenge}|epoch={epoch}|reason=KEY_RETIRED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.txt');sig=d/(name+'.sig')
        doc.write_text(text)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    first,sig1=signed('first',a,'1'*64,1)
    second,sig2=signed('second',b,'2'*64,2)
    assert 'epoch=1' in cmd(binary,'append',*common,first,sig1,rootpub)
    first_history=registry.read_bytes()
    assert 'status=REVOKED' in cmd(binary,'status',*common,a)
    assert 'NOT_OBSERVED_NOT_PROVEN_ACTIVE' in cmd(binary,'status',*common,b)
    assert 'revocations=1' in cmd(binary,'audit',*common)
    captured=cmd(binary,'capture',registry).splitlines(keepends=True)
    assert len(captured)==3
    checkpoint=d/'historical363';checkpoint.write_text(''.join(captured[:2]))
    pin=sha(checkpoint.read_bytes())
    assert captured[2].strip()==f'OUTSIDE_SHA256|{pin}'
    assert 'pinned_revocations=1|current_revocations=1' in cmd(binary,'compare',registry,checkpoint,pin,root,enrollment)
    cmd(binary,'append',*common,first,sig1,rootpub,ok=False)
    assert registry.read_bytes()==first_history
    stale,s_stale=signed('stale',b,'3'*64,1)
    cmd(binary,'append',*common,stale,s_stale,rootpub,ok=False)
    duplicate,s_dup=signed('duplicate',a,'4'*64,2)
    cmd(binary,'append',*common,duplicate,s_dup,rootpub,ok=False)
    invalid,s_inv=signed('invalid',b,'5'*64,2,otherpriv)
    cmd(binary,'append',*common,invalid,s_inv,rootpub,ok=False)
    cmd(binary,'append',*common,second,sig2,otherpub,ok=False)
    unknown,s_unk=signed('unknown',other,'6'*64,2)
    cmd(binary,'append',*common,unknown,s_unk,rootpub,ok=False)
    assert 'epoch=2' in cmd(binary,'append',*common,second,sig2,rootpub)
    final=registry.read_bytes()
    assert 'revocations=2' in cmd(binary,'audit',*common)
    assert 'status=REVOKED' in cmd(binary,'status',*common,a)
    assert 'status=REVOKED' in cmd(binary,'status',*common,b)
    assert 'pinned_revocations=1|current_revocations=2' in cmd(binary,'compare',registry,checkpoint,pin,root,enrollment)
    # Log remains syntactically valid when rolled back, but a frozen outside pin reveals it.
    registry.write_bytes(start)
    assert 'revocations=0' in cmd(binary,'audit',*common)
    cmd(binary,'compare',registry,checkpoint,pin,root,enrollment,ok=False)
    # Recompute a completely valid local first-revocation fork with a new challenge.
    header=first_history.decode().splitlines(keepends=True)[0]
    firstbody=first_history.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    forkbody=firstbody.replace('challenge='+'1'*64,'challenge='+'7'*64)
    fork=(header+forkbody+'|sha256='+sha(forkbody.encode())+'\n').encode()
    registry.write_bytes(fork)
    assert 'revocations=1' in cmd(binary,'audit',*common)
    cmd(binary,'compare',registry,checkpoint,pin,root,enrollment,ok=False)
    # Coordinated local replacement of BOTH history and caller-provided outside pin cannot be prevented.
    replaced=cmd(binary,'capture',registry).splitlines(keepends=True)
    checkpoint.write_text(''.join(replaced[:2]))
    assert 'CALLER_RETAINED_UNVERIFIED' in cmd(binary,'compare',registry,checkpoint,sha(checkpoint.read_bytes()),root,enrollment)
    registry.write_bytes(final);checkpoint.write_text(''.join(captured[:2]))
    cmd(binary,'compare',registry,checkpoint,'0'*64,root,enrollment,ok=False)
    cmd(binary,'compare',registry,checkpoint,pin,other,enrollment,ok=False)
    cmd(binary,'compare',registry,checkpoint,pin,root,'0'*64,ok=False)
    registry.write_bytes(final[:-1])
    cmd(binary,'audit',*common,ok=False)
    registry.write_bytes(final)
    lock=pathlib.Path(str(registry)+'.lock');lock.write_text('busy')
    cmd(binary,'audit',*common,ok=False);lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-363","root_ed25519_revocations":2,"retired_key_reuse":"REJECTED","original_fixed_pin_rollback":"REJECTED","history_fork":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON363 root-signed revocation, retired reuse and frozen outside history PASS; independent custody HOLD')
