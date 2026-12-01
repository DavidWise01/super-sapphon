#!/usr/bin/env python3
"""SAPPHON-364 signed historical revocation witnesses: fixed pin, forks, conflicting signatures."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust363,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*a,ok=True):
    p=subprocess.run([str(v) for v in a],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(a,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def keys(name):
        private=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        call('openssl','genpkey','-algorithm','Ed25519','-out',private)
        call('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    p1,k1,id1=keys('witness1')
    p2,k2,id2=keys('witness2')
    fake,fakepub,fakeid=keys('substitute')
    root='a'*64;enrollment='b'*64;custodian_a='c'*64;custodian_b='d'*64;challenge='e'*64
    history=d/'registry363'
    call(rust363,'init',history,root,enrollment,custodian_a,custodian_b)
    genesis=history.read_bytes()
    body=f'SAPPHON363|1|sequence=1|custodian={custodian_a}|challenge={"1"*64}|revocation_sha256={"f"*64}|previous={sha(genesis)}|old_status=REVOKED|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    one=genesis+(body+'|sha256='+sha(body.encode())+'\n').encode()
    history.write_bytes(one)
    capture=call(rust363,'capture',history).splitlines(keepends=True)
    assert len(capture)==3
    checkpoint=d/'fixed363'
    checkpoint.write_text(''.join(capture[:2]))
    outside=sha(checkpoint.read_bytes())
    assert capture[2].strip()==f'OUTSIDE_SHA256|{outside}'
    def signed(name,priv,identity,checkpoint_hash=outside,nonce=challenge,revs=1):
        claim=f'SAPPHON364WITNESS|1|signer={identity}|challenge={nonce}|revocations={revs}|checkpoint_sha256={checkpoint_hash}|root={root}|enrollment_sha256={enrollment}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.txt');sig=d/(name+'.sig');doc.write_text(claim)
        call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    a,asig=signed('a',p1,id1);b,bsig=signed('b',p2,id2)
    def verify(x=a,xsig=asig,xkey=k1,xpin=id1,y=b,ysig=bsig,ykey=k2,ypin=id2,pin=outside,nonce=challenge,minimum='1',ok=True):
        return call(binary,'verify',history,checkpoint,pin,root,enrollment,rust363,nonce,minimum,x,xsig,xkey,xpin,y,ysig,ykey,ypin,ok=ok)
    assert 'TWO_SIGNED_REVOCATION_CHECKPOINTS_HOLD' in verify()
    assert 'SIGNED_REVOCATION_CLAIMS_MATCH_HOLD' in call(binary,'compare',a,asig,k1,id1,b,bsig,k2,id2)
    conflicting,csig=signed('conflict',p2,id2,'9'*64)
    verify(y=conflicting,ysig=csig,ok=False)
    call(binary,'compare',a,asig,k1,id1,conflicting,csig,k2,id2,ok=False)
    stale,stalesig=signed('stale',p2,id2,outside,challenge,0)
    verify(y=stale,ysig=stalesig,ok=False)
    verify(minimum='2',ok=False)
    verify(nonce='0'*64,ok=False)
    verify(pin='0'*64,ok=False)
    verify(ypin=fakeid,ok=False)
    verify(ykey=fakepub,ok=False)
    verify(y=d/'missing-witness',ok=False)
    verify(y=a,ysig=asig,ykey=k1,ypin=id1,ok=False)
    # Coherent, shorter source-owned ledger is rejected against the retained outside checkpoint.
    history.write_bytes(genesis)
    assert 'revocations=0' in call(rust363,'audit',history,root,enrollment,custodian_a,custodian_b)
    verify(ok=False)
    # Internally consistent substitute branch also rejected against fixed outside pin.
    changed=body.replace('challenge='+'1'*64,'challenge='+'8'*64)
    history.write_bytes(genesis+(changed+'|sha256='+sha(changed.encode())+'\n').encode())
    assert 'revocations=1' in call(rust363,'audit',history,root,enrollment,custodian_a,custodian_b)
    verify(ok=False)
    # Re-pinning everything locally creates a self-consistent fake world. This test preserves HOLD.
    alternate=call(rust363,'capture',history).splitlines(keepends=True)
    checkpoint.write_text(''.join(alternate[:2]))
    alternate_pin=sha(checkpoint.read_bytes())
    aa,aasig=signed('repoint_a',p1,id1,alternate_pin)
    bb,bbsig=signed('repoint_b',p2,id2,alternate_pin)
    assert 'CALLER_SUPPLIED_UNVERIFIED' in verify(x=aa,xsig=aasig,y=bb,ysig=bbsig,pin=alternate_pin)
    history.write_bytes(one)
    checkpoint.write_text(''.join(capture[:2]))
    a.write_text(a.read_text().replace('revocations=1','revocations=2'))
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-364","genuine_ed25519_signers":2,"signed_conflicting_checkpoints":"REJECTED","original_fixed_pin_rollback":"REJECTED","coordinated_full_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON364 dual Ed25519 revocation witness consistency PASS; independently retained custody HOLD')
