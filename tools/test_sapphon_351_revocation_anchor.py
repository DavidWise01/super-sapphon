#!/usr/bin/env python3
"""SAPPHON-351 fixed-pin revocation ancestry and coordinated rollback qualification."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

exe, evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
    p=subprocess.run([exe,*map(str,args)],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
freeze='a'*64; genesis='b'*64; successor='c'*64; next_successor='d'*64
header=f'SAPPHON350REGISTRY|1|freeze_sha256={freeze}|genesis_custodian={genesis}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
def append(raw,old,new,sequence,old_highwater,new_highwater,rotation):
    head=sha(raw) if sequence==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
    body=f'SAPPHON350|1|sequence={sequence}|old_custodian={old}|new_custodian={new}|old_highwater={old_highwater}|new_highwater={new_highwater}|rotation_sha256={rotation}|previous={head}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
with tempfile.TemporaryDirectory() as directory:
    d=pathlib.Path(directory);ledger=d/'registry350';receipt=d/'anchor351'
    first=append(header,genesis,successor,1,1,2,'e'*64)
    second=append(first,successor,next_successor,2,2,3,'f'*64)
    ledger.write_bytes(first)
    output=run('capture',ledger).splitlines(keepends=True)
    assert len(output)==3
    receipt.write_text(''.join(output[:2]))
    pin=output[2].split('|',1)[1].strip()
    assert pin==sha(receipt.read_bytes())
    assert 'pinned_rotations=1|current_rotations=1' in run('verify',ledger,receipt,pin,genesis)
    ledger.write_bytes(second)
    assert 'pinned_rotations=1|current_rotations=2' in run('verify',ledger,receipt,pin,genesis)
    # Rewritten local future remains permitted only when pinned prefix is intact.
    rewritten=append(first,successor,'1'*64,2,2,3,'2'*64)
    ledger.write_bytes(rewritten)
    assert 'pinned_rotations=1|current_rotations=2' in run('verify',ledger,receipt,pin,genesis)
    # Full rollback makes local ledger self-consistent, but violates fixed outside anchor.
    ledger.write_bytes(header)
    run('verify',ledger,receipt,pin,genesis,ok=False)
    # An internally hash-consistent rewrite of the entire history fails its original pin.
    fork=append(header,genesis,'9'*64,1,1,2,'8'*64)
    ledger.write_bytes(fork)
    run('verify',ledger,receipt,pin,genesis,ok=False)
    # Locally replaced receipt cannot change fixed external expected digest.
    alt=run('capture',ledger).splitlines(keepends=True)
    receipt.write_text(''.join(alt[:2]))
    run('verify',ledger,receipt,pin,genesis,ok=False)
    # Compromising local evidence AND caller-supplied pin can create a replacement world.
    assert 'CALLER_SUPPLIED_UNVERIFIED' in run('verify',ledger,receipt,sha(receipt.read_bytes()),genesis)
    receipt.write_text(''.join(output[:2]))
    ledger.write_bytes(first)
    run('verify',ledger,receipt,pin,successor,ok=False)
    run('verify',ledger,receipt,'0'*64,genesis,ok=False)
    ledger.write_bytes(first[:-1])
    run('verify',ledger,receipt,pin,genesis,ok=False)
    ledger.write_bytes(first)
    receipt.write_bytes(receipt.read_bytes()[:-1])
    run('verify',ledger,receipt,pin,genesis,ok=False)
    # Resurrected identity is disallowed by the SAPPHON-350 history grammar.
    ledger.write_bytes(append(first,successor,genesis,2,2,3,'7'*64))
    receipt.write_text(''.join(output[:2]))
    run('verify',ledger,receipt,pin,genesis,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-351","pinned_revocation_rollback":"REJECTED","revoked_resurrection":"REJECTED","append_only_successor":"PASS","custody":"INDEPENDENCE_UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON351 external highwater rollback, fork and resurrected identity qualification PASS; custody HOLD')
