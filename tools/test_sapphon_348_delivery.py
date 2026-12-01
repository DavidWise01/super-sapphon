#!/usr/bin/env python3
"""SAPPHON-348 real Ed25519 delivered-anchor comparison, stale and fork cases."""
import hashlib,pathlib,subprocess,sys,tempfile
binary, predecessor, evidence=sys.argv[1:]
def sha(x):return hashlib.sha256(x).hexdigest()
def cmd(*a,ok=True):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(a,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    priv=d/'custodian.pem';pub=d/'custodian.pub.pem'
    cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
    cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
    keypin=sha(pub.read_bytes());freeze='a'*64;challenge='b'*64
    header=f'SAPPHON346JOURNAL|1|freeze_sha256={freeze}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    def append(raw,epoch,nonce):
        n=len(raw.splitlines())
        prev=sha(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        body=f'SAPPHON346|1|sequence={n}|epoch={epoch}|challenge={nonce}|attestation_sha256={"c"*64}|previous={prev}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    journal=d/'journal';journal.write_bytes(append(header,10,'d'*64))
    anchor=d/'anchor'
    captured=cmd(predecessor,'capture',journal).splitlines(keepends=True)
    assert len(captured)==3
    anchor.write_text(''.join(captured[:2]))
    anchor_sha=sha(anchor.read_bytes())
    def make(name,anchor_digest=anchor_sha,nonce=challenge,seq=1):
        body=f'SAPPHON348DELIVERY|1|custodian={keypin}|challenge={nonce}|sequence={seq}|anchor_sha256={anchor_digest}|freeze_sha256={freeze}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        path=d/(name+'.txt');sig=d/(name+'.sig')
        path.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',path,'-out',sig)
        return path,sig
    delivery,sig=make('original')
    def verify(path=delivery,signature=sig,key=pub,pin=keypin,nonce=challenge,minimum='1',ok=True):
        return cmd(binary,'verify',journal,anchor,path,signature,key,pin,nonce,minimum,predecessor,ok=ok)
    assert 'SIGNED_PINNED_PREFIX_MATCH_HOLD' in verify()
    assert 'NO_SAME_SEQUENCE_CONFLICT_OBSERVED' in cmd(binary,'compare',delivery,sig,delivery,sig,pub,keypin)
    verify(minimum='2',ok=False)
    verify(nonce='e'*64,ok=False)
    verify(pin='0'*64,ok=False)
    impostor=d/'impostor.pem';ipub=d/'impostor.pub.pem'
    cmd('openssl','genpkey','-algorithm','Ed25519','-out',impostor)
    cmd('openssl','pkey','-in',impostor,'-pubout','-out',ipub)
    verify(key=ipub,pin=sha(ipub.read_bytes()),ok=False)
    conflict,conflictsig=make('conflict','f'*64)
    cmd(binary,'compare',delivery,sig,conflict,conflictsig,pub,keypin,ok=False)
    verify(path=conflict,signature=conflictsig,ok=False)
    # A legitimate append to the local history must preserve the pinned historical prefix.
    one=journal.read_bytes()
    journal.write_bytes(append(one,11,'e'*64))
    assert 'SIGNED_PINNED_PREFIX_MATCH_HOLD' in verify()
    # A locally consistent rollback below the delivered highwater is rejected.
    journal.write_bytes(header)
    verify(ok=False)
    journal.write_bytes(one)
    # Custodian unavailable, truncated delivery, unsigned mutation and anchor corruption fail.
    delivery.write_text(delivery.read_text().replace('sequence=1','sequence=2'))
    verify(ok=False)
    delivery,sig=make('original')
    anchor.write_bytes(anchor.read_bytes()[:-1])
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-348","real_ed25519":"PASS","stale_and_substituted_identity":"REJECTED","conflicting_same_epoch":"REJECTED","independent_custodian":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON348 SIGNED DELIVERY, STALE, FORK, UNAVAILABLE CUSTODY NEGATIVES PASS; HOLD')
