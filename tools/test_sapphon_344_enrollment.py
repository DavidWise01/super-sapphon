#!/usr/bin/env python3
"""SAPPHON-344 separately keyed Ed25519 enrollment, signatures, and HOLD tests."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

exe, output = sys.argv[1:]
def digest(data): return hashlib.sha256(data).hexdigest()
def run(*args,ok=True):
    p=subprocess.run(list(map(str,args)),text=True,capture_output=True)
    assert (p.returncode==0)==ok,(args,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.priv.pem');public=d/(name+'.pub.pem')
        run('openssl','genpkey','-algorithm','Ed25519','-out',private)
        run('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,digest(public.read_bytes())
    authpriv,authpub,auth=key('authority')
    witnesspriv,witnesspub,witness=key('witness')
    alternatepriv,alternatepub,alternate=key('alternate')
    assert auth!=witness and auth!=alternate
    freeze='a'*64;challenge='b'*64
    def sign(name,body,private):
        src=d/(name+'.txt');sig=d/(name+'.sig')
        src.write_text(body)
        run('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',src,'-out',sig)
        return src,sig
    def enroll(w=witness,c=challenge,priv=authpriv):
        b=f'SAPPHON344ENROLL|1|authority_sha256={auth}|witness_sha256={w}|freeze_sha256={freeze}|challenge={c}|epoch=7|role=WITNESS_ONLY|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign('enrollment',b,priv)
    def claim(w=witness,c=challenge,priv=witnesspriv):
        b=f'SAPPHON343|1|issuer={w}|challenge={c}|epoch=7|highwater=9|head={"c"*64}|freeze_sha256={freeze}|custody=CALLER_ASSERTED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign('claim',b,priv)
    e,es=enroll();c,cs=claim()
    args=[e,es,authpub,auth,c,cs,witnesspub,witness,freeze,challenge]
    assert 'role_separation=TWO_DISTINCT_PUBLIC_KEYS' in run(exe,'verify',*args)
    run(exe,'verify',*args[:-1], 'f'*64,ok=False)
    run(exe,'verify',*args[:3], '0'*64,*args[4:],ok=False)
    run(exe,'verify',e,es,authpub,auth,c,cs,alternatepub,alternate,freeze,challenge,ok=False)
    c.write_text(c.read_text().replace('highwater=9','highwater=8'))
    run(exe,'verify',*args,ok=False)
    c,cs=claim()
    e,es=enroll(w=alternate)
    run(exe,'verify',*args,ok=False)
    e,es=enroll()
    # Replacing an issuer signature with a different private key cannot authorize enrollment.
    e,es=enroll(priv=alternatepriv)
    run(exe,'verify',*args,ok=False)
    e,es=enroll()
    # Even correct signatures do not prove physically or organizationally independent custody.
    pathlib.Path(output).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(output).write_text('{"phase":"SAPPHON-344","ed25519_role_separation":"PASS","enrollment_mutation":"REJECTED","custody_independence":"UNVERIFIED","recovery":"HOLD"}\n')
print('SAPPHON-344 DISTINCT KEY ENROLLMENT PASS; INDEPENDENT CUSTODY HOLD')
