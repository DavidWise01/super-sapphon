#!/usr/bin/env python3
"""Fixed outside pin vs coordinated journal rollback / replacement; all results HOLD."""
import hashlib, pathlib, subprocess, sys, tempfile
exe,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
f='a'*64
header=f'SAPPHON346JOURNAL|1|freeze_sha256={f}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
def append(raw,epoch,challenge):
    n=len(raw.splitlines())
    prev=sha(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
    body=f'SAPPHON346|1|sequence={n}|epoch={epoch}|challenge={challenge}|attestation_sha256={"c"*64}|previous={prev}|freeze_sha256={f}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);j=d/'journal';anchor=d/'anchor'
    one=append(header,10,'b'*64)
    two=append(one,11,'d'*64)
    j.write_bytes(two)
    out=cmd('capture',j)
    lines=out.splitlines(keepends=True)
    assert len(lines)==3
    anchor.write_text(''.join(lines[:2]))
    pin=lines[2].strip().split('|',1)[1]
    assert pin==sha(anchor.read_bytes())
    assert 'pinned_highwater=2|current_highwater=2' in cmd('verify',j,anchor,pin)
    j.write_bytes(append(two,12,'e'*64))
    assert 'pinned_highwater=2|current_highwater=3' in cmd('verify',j,anchor,pin)
    j.write_bytes(one)
    cmd('verify',j,anchor,pin,ok=False)
    # Two locally self-consistent rewritten histories have different pinned ancestry.
    rewritten=append(append(header,10,'f'*64),11,'1'*64)
    j.write_bytes(rewritten)
    cmd('verify',j,anchor,pin,ok=False)
    # Replacement of the local receipt cannot change a separately retained digest.
    newreceipt=cmd('capture',j).splitlines(keepends=True)
    anchor.write_text(''.join(newreceipt[:2]))
    cmd('verify',j,anchor,pin,ok=False)
    # If attacker changes both local receipt AND caller-supplied pin, it can still pass:
    # independent custody is not established by this qualification.
    assert 'CALLER_SUPPLIED_UNVERIFIED' in cmd('verify',j,anchor,sha(anchor.read_bytes()))
    anchor.write_text(''.join(lines[:2]))
    j.write_bytes(two)
    cmd('verify',j,anchor,'0'*64,ok=False)
    j.write_bytes(two[:-1])
    cmd('verify',j,anchor,pin,ok=False)
    j.write_bytes(two)
    anchor.write_bytes(anchor.read_bytes()[:-1])
    cmd('verify',j,anchor,pin,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-347","fixed_pin_rollback_rejection":"PASS","prefix_fork_rejection":"PASS","reanchor_attack":"DETECTABLE_ONLY_WITH_FIXED_OUTSIDE_PIN","independent_custody":"UNVERIFIED","recovery":"HOLD"}\n')
print('SAPPHON-347 FIXED PIN / REWRITE / ROLLBACK QUALIFIED; EXTERNAL CUSTODY HOLD')
