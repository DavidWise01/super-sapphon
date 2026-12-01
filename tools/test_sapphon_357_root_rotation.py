#!/usr/bin/env python3
"""SAPPHON-357 genuine dual Ed25519 rotation, source-owned pinned ancestry negatives."""
import hashlib,pathlib,subprocess,sys,tempfile
exe,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t)
    def keys(name):
        private=d/(name+'.private.pem');public=d/(name+'.public.pem')
        call('openssl','genpkey','-algorithm','Ed25519','-out',private)
        call('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    ok,op,old=keys('old');nk,np,new=keys('new');ik,ip,impostor=keys('impostor')
    challenge='a'*64;enrollment='b'*64;custodian='c'*64;predecessor='d'*64
    delegation=d/'original356.delegation'
    delegation.write_text(f'SAPPHON356DELEGATE|1|root={old}|custodian={custodian}|challenge={challenge}|minimum_sessions=1|enrollment_sha256={enrollment}|root_authority=CALLER_PINNED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
    retrieval=d/'original356.retrieval'
    retrieval.write_text(f'SAPPHON356RETRIEVE|1|custodian={custodian}|challenge={challenge}|sessions=1|delivery_sha256={"e"*64}|anchor_sha256={"f"*64}|delegation_sha256={sha(delegation.read_bytes())}|enrollment_sha256={enrollment}|channel=FILE_FIXTURE_UNVERIFIED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
    def sign(doc,priv,name):
        sig=d/(name+'.sig')
        call('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',doc,'-out',sig)
        return sig
    rotation=d/'rotation357'
    rotation.write_text(f'SAPPHON357ROTATE|1|old_root={old}|new_root={new}|challenge={challenge}|epoch=1|predecessor_rotation_sha256={predecessor}|delegation356_sha256={sha(delegation.read_bytes())}|retrieval356_sha256={sha(retrieval.read_bytes())}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n')
    osig=sign(rotation,ok,'old');nsig=sign(rotation,nk,'new')
    args=[rotation,osig,nsig,op,old,np,new,sha(rotation.read_bytes()),challenge,'1',predecessor,delegation,retrieval]
    def verify(a=args,success=True):return call(exe,'verify',*a,ok=success)
    assert 'DUAL_SIGNED_ROOT_SUCCESSION_HOLD' in verify()
    def reject(i,value):
        changed=args.copy();changed[i]=value;verify(changed,False)
    reject(1,sign(rotation,ik,'impostor'))
    reject(2,sign(rotation,ik,'impostor_new'))
    reject(3,ip)
    reject(4,impostor)
    reject(5,ip)
    reject(6,impostor)
    reject(7,'0'*64)
    reject(8,'0'*64)
    reject(9,'0')
    reject(9,'01')
    reject(10,'0'*64)
    reject(11,d/'missing-delegation')
    reject(12,d/'missing-retrieval')
    # Signatures can remain mathematically valid while original pinned 356 evidence is replaced.
    previous=delegation.read_bytes()
    delegation.write_bytes(previous.replace(f'root={old}'.encode(),f'root={new}'.encode()))
    verify(args,False)
    delegation.write_bytes(previous)
    original=retrieval.read_bytes()
    retrieval.write_bytes(original.replace(f'challenge={challenge}'.encode(),f'challenge={"0"*64}'.encode()))
    verify(args,False)
    retrieval.write_bytes(original)
    # A compromised controller could re-sign a fabricated root and supply a new pin.
    # This phase proves only rejection against externally fixed original evidence.
    assert 'independent_witnesses=0' in verify() and 'decision=HOLD' in verify()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-357","dual_ed25519_rotation":"PASS","substituted_root_or_signature":"REJECTED","ancestral_evidence_replacement":"REJECTED","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON357 dual-signed original-pinned root succession PASS; custody HOLD')
