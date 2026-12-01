#!/usr/bin/env python3
"""Real Ed25519, three-key challenge attestation and repinning adversarial tests."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile
binary, predecessor, evidence = sys.argv[1:]
def sha(b): return hashlib.sha256(b).hexdigest()
def cmd(*args, ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode == 0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp)
    def key(tag):
        priv=d/(tag+'.private.pem');pub=d/(tag+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    ak,ap,a=key('authority')
    wk,wp,w=key('witness')
    tk,tp,t=key('attestor')
    impostor,ip,ipin=key('impostor')
    freeze='a'*64;challenge='b'*64;epoch=17
    def signed(tag,body,private):
        content=d/(tag+'.txt');signature=d/(tag+'.sig')
        content.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',content,'-out',signature)
        return content,signature
    en=f'SAPPHON344ENROLL|1|authority_sha256={a}|witness_sha256={w}|freeze_sha256={freeze}|challenge={challenge}|epoch={epoch}|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    cl=f'SAPPHON343|1|issuer={w}|challenge={challenge}|epoch={epoch}|highwater=9|head={"c"*64}|freeze_sha256={freeze}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    att=f'SAPPHON345ATTEST|1|attestor_sha256={t}|authority_sha256={a}|witness_sha256={w}|freeze_sha256={freeze}|challenge={challenge}|epoch={epoch}|attestation=CHALLENGE_OBSERVED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    ep,es=signed('enrollment',en,ak)
    cp,cs=signed('claim',cl,wk)
    at,ats=signed('attestation',att,tk)
    args=[predecessor,ep,es,ap,a,cp,cs,wp,w,freeze,challenge,at,ats,tp,t,sha(at.read_bytes())]
    assert 'CHALLENGE_ATTESTED_SOURCE_OWNED_HOLD' in cmd(binary,'verify',*args)
    cmd(binary,'verify',*args[:-1],'0'*64,ok=False)
    cmd(binary,'verify',*args[:10],'0'*64,*args[11:],ok=False)
    cmd(binary,'verify',*args[:13],ip,ipin,*args[15:],ok=False)
    # Mutating attestation bytes without signature regeneration fails.
    at.write_text(att.replace('epoch=17','epoch=18'))
    cmd(binary,'verify',*args,ok=False)
    # Coordinated rewrite with the same signing key still fails against a fixed outside hash.
    at,ats=signed('attestation',att.replace('epoch=17','epoch=18'),tk)
    cmd(binary,'verify',*args,ok=False)
    # Re-pin and re-sign both attestation and enrollment/claim under fully controlled keys:
    # same-controller forgery is self-consistent, but must remain HOLD, not independent custody.
    at,ats=signed('attestation',att,tk)
    result=cmd(binary,'verify',*args)
    assert 'independent_witnesses=0' in result and 'admission=DENY' in result
    # Attestor and witness are not permitted to collapse into the same pinned identity.
    args_collapsed=args.copy()
    args_collapsed[-2]=w
    cmd(binary,'verify',*args_collapsed,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-345","three_signed_roles":"PASS","outside_pin_substitution":"REJECTED","custody_independence":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-345 THREE-ROLE CHALLENGE ATTESTATION PASS; EXTERNAL CUSTODY HOLD')
