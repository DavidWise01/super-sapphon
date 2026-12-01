#!/usr/bin/env python3
"""SAPPHON-354 fixed outside pin, enrollment replacement, rollback and historical fork."""
import hashlib,pathlib,subprocess,sys,tempfile
exe,evidence=sys.argv[1:]
def digest(data):return hashlib.sha256(data).hexdigest()
def cmd(*a,ok=True):
    p=subprocess.run([str(exe),*map(str,a)],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(a,p.returncode,p.stdout,p.stderr)
    return p.stdout
freeze='a'*64;genesis='b'*64;authority='c'*64;witness='d'*64;enrollment='e'*64
head=f'SAPPHON353LOG|1|freeze_sha256={freeze}|genesis_custodian={genesis}|authority={authority}|witness={witness}|enrollment_sha256={enrollment}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
def add(raw,n,rot,challenge,anchor):
    previous=digest(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
    body=f'SAPPHON353|1|sequence={n}|rotations={rot}|challenge={challenge}|anchor_sha256={anchor}|previous={previous}|enrollment_sha256={enrollment}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    return raw+(body+'|sha256='+digest(body.encode())+'\n').encode()
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t);journal=d/'continuity353';outside=d/'anchor354'
    one=add(head,1,3,'1'*64,'f'*64)
    two=add(one,2,4,'2'*64,'9'*64)
    journal.write_bytes(one)
    output=cmd('capture',journal).splitlines(keepends=True)
    assert len(output)==3
    outside.write_text(''.join(output[:2]))
    pin=output[2].strip().split('|',1)[1]
    assert digest(outside.read_bytes())==pin
    assert 'pinned_sessions=1|current_sessions=1' in cmd('verify',journal,outside,pin,enrollment)
    journal.write_bytes(two)
    assert 'pinned_sessions=1|current_sessions=2' in cmd('verify',journal,outside,pin,enrollment)
    # Rewritten successor beyond pinned history is comparison-eligible, but not qualified to sign.
    alternative=add(one,2,5,'3'*64,'8'*64)
    journal.write_bytes(alternative)
    assert 'pinned_sessions=1|current_sessions=2' in cmd('verify',journal,outside,pin,enrollment)
    # Rollback of the whole locally valid chain is caught at fixed outside highwater.
    journal.write_bytes(head)
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    # Locally coherent replacement of historical prefix is caught.
    fork=add(head,1,3,'4'*64,'f'*64)
    journal.write_bytes(fork)
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    # Replacing the local receipt without changing the independently fixed hash fails.
    forged=cmd('capture',journal).splitlines(keepends=True)
    outside.write_text(''.join(forged[:2]))
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    # Changing both local records and the supposedly external hash is NOT prevented.
    assert 'CALLER_SUPPLIED_UNVERIFIED' in cmd('verify',journal,outside,digest(outside.read_bytes()),enrollment)
    journal.write_bytes(two);outside.write_text(''.join(output[:2]))
    cmd('verify',journal,outside,pin,'0'*64,ok=False)
    cmd('verify',journal,outside,'0'*64,enrollment,ok=False)
    # Changed genesis/enrollment can create coherent local file but cannot pass fixed outside anchor.
    rewritten_genesis=head.replace(enrollment.encode(),('0'*64).encode())
    journal.write_bytes(rewritten_genesis)
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    # Corruption and damaged receipt both fail closed.
    journal.write_bytes(two[:-1])
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    journal.write_bytes(two);outside.write_bytes(outside.read_bytes()[:-1])
    cmd('verify',journal,outside,pin,enrollment,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-354","fixed_pin_rollback":"REJECTED","historical_prefix_rewrite":"REJECTED","enrollment_substitution":"REJECTED","append_only_extension":"PASS","outside_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-354 PINNED WITNESS CONTINUITY PASS; EXTERNAL CUSTODY HOLD')
