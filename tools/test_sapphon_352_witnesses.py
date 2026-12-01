#!/usr/bin/env python3
"""SAPPHON-352: actual Ed25519 signed historical revocation witnesses."""
import hashlib,pathlib,subprocess,sys,tempfile
exe,rust351,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t)
    def keys(name):
        private=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    ak,ap,aid=keys('witness_a')
    bk,bp,bid=keys('witness_b')
    assert aid!=bid
    freeze='a'*64;genesis='b'*64;successor='c'*64;challenge='d'*64
    header=f'SAPPHON350REGISTRY|1|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    head=sha(header)
    body=f'SAPPHON350|1|sequence=1|old_custodian={genesis}|new_custodian={successor}|old_highwater=1|new_highwater=2|rotation_sha256={"e"*64}|previous={head}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    one=header+(body+'|sha256='+sha(body.encode())+'\n').encode()
    registry=d/'registry350';registry.write_bytes(one)
    lines=cmd(rust351,'capture',registry).splitlines(keepends=True)
    assert len(lines)==3
    anchor=d/'anchor351';anchor.write_text(''.join(lines[:2]))
    anchor_sha=sha(anchor.read_bytes())
    def sign(name,pub_hash,private,pinned_anchor=anchor_sha,nonce=challenge,rotations=1):
        payload=f'SAPPHON352WITNESS|1|witness={pub_hash}|challenge={nonce}|rotations={rotations}|anchor_sha256={pinned_anchor}|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.receipt');sig=d/(name+'.sig')
        doc.write_text(payload)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    ad,asig=sign('a',aid,ak)
    bd,bsig=sign('b',bid,bk)
    def verify(da=ad,sa=asig,pa=ap,ia=aid,db=bd,sb=bsig,pb=bp,ib=bid,nonce=challenge,ok=True):
        return cmd(exe,'verify',registry,anchor,genesis,rust351,da,sa,pa,ia,db,sb,pb,ib,nonce,ok=ok)
    assert 'TWO_SIGNED_REVOCATION_WITNESSES_MATCH_HOLD' in verify()
    assert 'SIGNED_CHECKPOINTS_MATCH_HOLD' in cmd(exe,'compare',ad,asig,ap,aid,bd,bsig,bp,bid)
    verify(ib=aid,ok=False)
    verify(nonce='f'*64,ok=False)
    bd2,bsig2=sign('b_conflict',bid,bk,'0'*64)
    verify(db=bd2,sb=bsig2,ok=False)
    cmd(exe,'compare',ad,asig,ap,aid,bd2,bsig2,bp,bid,ok=False)
    stale,stalesig=sign('b_stale',bid,bk,anchor_sha,challenge,0)
    verify(db=stale,sb=stalesig,ok=False)
    cmd(exe,'compare',ad,asig,ap,aid,stale,stalesig,bp,bid,ok=False)
    # Wrong identity or physically missing historical proof must not pass.
    verify(db=d/'missing',ok=False)
    verify(da=ad,sa=asig,pa=bp,ia=bid,ok=False)
    registry.write_bytes(header)
    verify(ok=False)
    registry.write_bytes(one)
    damaged=one[:-1]
    registry.write_bytes(damaged)
    verify(ok=False)
    registry.write_bytes(one)
    anchor.write_bytes(anchor.read_bytes()[:-1])
    verify(ok=False)
    # Both private keys are held by this CI fixture; no independent custodian is evidenced.
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-352","real_ed25519_signers":2,"matching_receipts":"PASS","conflicting_history":"REJECTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON-352 TWO SIGNED WITNESSES AND HISTORICAL CONFLICT TESTS PASS; INDEPENDENCE HOLD')
