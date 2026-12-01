#!/usr/bin/env python3
"""SAPPHON-343 real Ed25519 qualification under a synthetic, caller-owned key."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

binary, predecessor, output = sys.argv[1:]
def digest(x): return hashlib.sha256(x).hexdigest()
def cmd(*args, ok=True):
    p=subprocess.run(list(map(str,args)),text=True,capture_output=True)
    assert (p.returncode == 0)==ok,(args,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as temp:
    d=pathlib.Path(temp)
    key=d/'private.pem'; pub=d/'public.pem'
    cmd('openssl','genpkey','-algorithm','Ed25519','-out',key)
    cmd('openssl','pkey','-in',key,'-pubout','-out',pub)
    issuer=digest(pub.read_bytes())
    freeze='a'*64; challenge='b'*64
    header=f'SAPPHON341REGISTRY|1|freeze_sha256={freeze}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'
    reg=d/'registry';reg.write_text(header)
    result=cmd(predecessor,'capture',reg).splitlines(keepends=True)
    assert len(result)==3
    receipt=d/'receipt';receipt.write_text(''.join(result[:2]))
    first=result[0].strip().split('|')
    fields=dict(x.split('=',1) for x in first if '=' in x)
    head=fields['head'];water=fields['highwater']
    def make_claim(name,head_value=head,highwater=water,challenge_value=challenge):
        body=f'SAPPHON343|1|issuer={issuer}|challenge={challenge_value}|epoch=1|highwater={highwater}|head={head_value}|freeze_sha256={freeze}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        claim=d/(name+'.claim');sig=d/(name+'.sig')
        claim.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',key,'-rawin','-in',claim,'-out',sig)
        return claim,sig
    a,sa=make_claim('a')
    out=cmd(binary,'verify',reg,receipt,a,sa,pub,issuer,predecessor,challenge)
    assert 'SIGNED_PINNED_PREFIX_MATCHES_HOLD' in out
    assert 'NO_PAIRWISE_EQUIVOCATION_OBSERVED' in cmd(binary,'compare',a,sa,a,sa,pub,issuer)
    cmd(binary,'verify',reg,receipt,a,sa,pub,issuer,predecessor,'c'*64,ok=False)
    cmd(binary,'verify',reg,receipt,a,sa,pub,'0'*64,predecessor,challenge,ok=False)
    damaged=d/'damaged.claim';damaged.write_bytes(a.read_bytes().replace(b'epoch=1',b'epoch=2'))
    cmd(binary,'verify',reg,receipt,damaged,sa,pub,issuer,predecessor,challenge,ok=False)
    other=d/'other.pem'
    cmd('openssl','genpkey','-algorithm','Ed25519','-out',d/'otherkey')
    cmd('openssl','pkey','-in',d/'otherkey','-pubout','-out',other)
    cmd(binary,'verify',reg,receipt,a,sa,other,digest(other.read_bytes()),predecessor,challenge,ok=False)
    b,sb=make_claim('b','c'*64)
    cmd(binary,'compare',a,sa,b,sb,pub,issuer,ok=False)
    # Signature validity does not establish outsider custody; a locally-held private key can sign both.
    # A changed, correctly signed claim must not fit the historical 342 receipt.
    cmd(binary,'verify',reg,receipt,b,sb,pub,issuer,predecessor,challenge,ok=False)
    pathlib.Path(output).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(output).write_text('{"phase":"SAPPHON-343","real_ed25519":"PASS","equivocation_rejection":"PASS","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-343 ED25519 SIGNATURE / EQUIVOCATION NEGATIVE QUALIFICATION PASS; CUSTODY HOLD')
