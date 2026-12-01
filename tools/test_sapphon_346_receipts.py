#!/usr/bin/env python3
"""SAPPHON-346: signed multi-session receipt journal, replay, corruption, and reset regressions."""
import hashlib, pathlib, subprocess, sys, tempfile
binary, predecessor, enrollment_verifier, evidence = sys.argv[1:]
def sha(b): return hashlib.sha256(b).hexdigest()
def cmd(*a,ok=True):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(a,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem'); public=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    ak,ap,a=key('authority');wk,wp,w=key('witness');tk,tp,t=key('attestor')
    freeze='a'*64; journal=d/'journal'
    assert 'INITIALIZED' in cmd(binary,'init',journal,freeze)
    cmd(binary,'init',journal,freeze,ok=False)
    assert 'highwater=0' in cmd(binary,'audit',journal,freeze)
    def sign(name,body,priv):
        path=d/(name+'.txt');sig=d/(name+'.sig')
        path.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',path,'-out',sig)
        return path,sig
    def assertion(epoch,challenge):
        en=f'SAPPHON344ENROLL|1|authority_sha256={a}|witness_sha256={w}|freeze_sha256={freeze}|challenge={challenge}|epoch={epoch}|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        cl=f'SAPPHON343|1|issuer={w}|challenge={challenge}|epoch={epoch}|highwater=9|head={"c"*64}|freeze_sha256={freeze}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        at=f'SAPPHON345ATTEST|1|attestor_sha256={t}|authority_sha256={a}|witness_sha256={w}|freeze_sha256={freeze}|challenge={challenge}|epoch={epoch}|attestation=CHALLENGE_OBSERVED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        ep,es=sign('enroll',en,ak);cp,cs=sign('claim',cl,wk);atp,ats=sign('attest',at,tk)
        return [journal,freeze,predecessor,enrollment_verifier,ep,es,ap,a,cp,cs,wp,w,freeze,challenge,atp,ats,tp,t,sha(atp.read_bytes())]
    first=assertion(10,'b'*64)
    assert 'highwater=1' in cmd(binary,'record',*first)
    pinned=journal.read_bytes()
    cmd(binary,'record',*first,ok=False)
    assert journal.read_bytes()==pinned
    # Source-owned historical epoch cannot be silently reused, even with a different challenge.
    old=assertion(10,'c'*64)
    cmd(binary,'record',*old,ok=False)
    assert journal.read_bytes()==pinned
    next_=assertion(11,'d'*64)
    assert 'highwater=2' in cmd(binary,'record',*next_)
    assert 'highwater=2' in cmd(binary,'audit',journal,freeze)
    cmd(binary,'record',*next_,ok=False)
    newer=assertion(12,'e'*64)
    wrong=newer.copy();wrong[-1]='0'*64
    cmd(binary,'record',*wrong,ok=False)
    # Frozen reference is caller-bound, not silently substituted.
    wrong=newer.copy();wrong[1]='f'*64
    cmd(binary,'record',*wrong,ok=False)
    before=journal.read_bytes()
    journal.write_bytes(before[:-1])
    cmd(binary,'audit',journal,freeze,ok=False)
    cmd(binary,'record',*newer,ok=False)
    journal.write_bytes(before)
    journal.with_suffix('.lock').write_text('locked')
    cmd(binary,'audit',journal,freeze,ok=False)
    journal.with_suffix('.lock').unlink()
    # Whole-file rollback is internally well-formed, illustrating absence of outside protected highwater.
    journal.write_bytes(pinned)
    assert 'highwater=1' in cmd(binary,'audit',journal,freeze)
    journal.write_bytes(before)
    assert 'highwater=3' in cmd(binary,'record',*newer)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-346","native_three_epoch_receipts":"PASS","duplicate_challenge":"REJECTED","stale_epoch":"REJECTED","local_rollback_detection":"UNVERIFIED","independent_custody":"UNVERIFIED","recovery":"HOLD"}\n')
print('SAPPHON-346 RECEIPT JOURNAL MULTI-SESSION QUALIFICATION PASS; EXTERNAL CUSTODY HOLD')
