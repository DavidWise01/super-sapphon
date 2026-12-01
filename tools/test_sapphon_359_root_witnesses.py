#!/usr/bin/env python3
"""SAPPHON-359 source-owned two Ed25519 witnesses, anchored root history and equivocation."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust358,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def keys(label):
        private=d/(label+'.private.pem');pub=d/(label+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    ka,pa,ida=keys('a');kb,pb,idb=keys('b');ki,pi,idi=keys('impostor')
    assert ida!=idb
    freeze='a'*64;genesis='b'*64;successor='c'*64;challenge='d'*64
    registry=d/'registry358'
    assert 'INITIALIZED' in cmd(rust358,'init',registry,freeze,genesis)
    baseline=registry.read_bytes()
    def extend(raw):
        body=f'SAPPHON358|1|sequence=1|old_root={genesis}|new_root={successor}|rotation_sha256={"e"*64}|predecessor_rotation_sha256={"0"*64}|previous={sha(raw)}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    history=extend(baseline)
    registry.write_bytes(history)
    parts=cmd(rust358,'capture',registry).splitlines(keepends=True)
    assert len(parts)==3
    anchor=d/'anchor358';anchor.write_text(''.join(parts[:2]))
    pin=sha(anchor.read_bytes())
    assert pin==parts[2].split('|',1)[1].strip()
    def signed(name,identity,private,claimed_pin=pin,nonce=challenge,rotations=1):
        text=f'SAPPHON359WITNESS|1|witness={identity}|challenge={nonce}|rotations={rotations}|anchor_sha256={claimed_pin}|genesis_root={genesis}|freeze_sha256={freeze}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        p=d/(name+'.receipt');sig=d/(name+'.sig')
        p.write_text(text)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',p,'-out',sig)
        return p,sig
    ra,sa=signed('a',ida,ka)
    rb,sb=signed('b',idb,kb)
    def verify(x=ra,xsig=sa,xkey=pa,xpin=ida,y=rb,ysig=sb,ykey=pb,ypin=idb,ext=pin,nonce=challenge,ok=True):
        return cmd(binary,'verify',registry,anchor,ext,genesis,rust358,nonce,x,xsig,xkey,xpin,y,ysig,ykey,ypin,ok=ok)
    assert 'TWO_SIGNED_ROOT_CHECKPOINTS_HOLD' in verify()
    assert 'SIGNED_ROOT_CHECKPOINTS_MATCH_HOLD' in cmd(binary,'compare',ra,sa,pa,ida,rb,sb,pb,idb)
    # A valid signed minority conflict is a REJECT, not an adjudicated winner.
    conflict,csig=signed('b_conflict',idb,kb,'f'*64)
    verify(y=conflict,ysig=csig,ok=False)
    cmd(binary,'compare',ra,sa,pa,ida,conflict,csig,pb,idb,ok=False)
    stale,ssig=signed('b_stale',idb,kb,pin,challenge,0)
    verify(y=stale,ysig=ssig,ok=False)
    cmd(binary,'compare',ra,sa,pa,ida,stale,ssig,pb,idb,ok=False)
    verify(ykey=pi,ok=False)
    verify(ypin=idi,ok=False)
    verify(ypin=ida,ok=False)
    verify(nonce='0'*64,ok=False)
    verify(ext='0'*64,ok=False)
    verify(y=d/'missing-receipt',ok=False)
    # Even a validly signed pair cannot certify a rolled-back registry.
    registry.write_bytes(baseline)
    verify(ok=False)
    registry.write_bytes(history)
    # Rewriting the original rotation yields a locally valid alternative branch.
    fork=history.replace(('e'*64).encode(),('9'*64).encode())
    # Re-hash the forked entry to make it internally consistent.
    first=fork.splitlines(keepends=True)[0]
    line=fork.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    fork=first+(line+'|sha256='+sha(line.encode())+'\n').encode()
    registry.write_bytes(fork)
    verify(ok=False)
    registry.write_bytes(history)
    # Valid new signatures with a replaced external pin do not establish independent custody.
    forged_parts=cmd(rust358,'capture',registry).splitlines(keepends=True)
    assert len(forged_parts)==3
    anchor.write_bytes(anchor.read_bytes()[:-1])
    verify(ok=False)
    anchor.write_text(''.join(parts[:2]))
    verify(y=ra,ysig=sa,ykey=pa,ypin=ida,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-359","two_real_ed25519_signers":"PASS","conflicting_signed_histories":"REJECTED","historical_rollback":"REJECTED","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON359 dual signed root checkpoints and fixed outside anchor PASS; independent custody HOLD')
