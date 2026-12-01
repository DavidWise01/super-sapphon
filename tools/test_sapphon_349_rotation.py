#!/usr/bin/env python3
"""Dual-signed custodian transition, real Ed25519 and historical continuity."""
import hashlib, pathlib, subprocess, sys, tempfile

binary,rust348,rust347,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def keys(tag):
        private=d/(tag+'.private.pem');public=d/(tag+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    oldkey,oldpub,oldpin=keys('old')
    newkey,newpub,newpin=keys('new')
    impostor,imppub,imppin=keys('impostor')
    f='a'*64;old_challenge='b'*64;new_challenge='c'*64
    header=f'SAPPHON346JOURNAL|1|freeze_sha256={f}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    def append(raw,epoch,challenge):
        n=len(raw.splitlines())
        previous=sha(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        body=f'SAPPHON346|1|sequence={n}|epoch={epoch}|challenge={challenge}|attestation_sha256={"d"*64}|previous={previous}|freeze_sha256={f}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    journal=d/'journal'
    old_state=append(header,10,'e'*64)
    new_state=append(old_state,11,'f'*64)
    def anchor(name,state):
        journal.write_bytes(state)
        lines=cmd(rust347,'capture',journal).splitlines(keepends=True)
        assert len(lines)==3
        path=d/(name+'.anchor');path.write_text(''.join(lines[:2]))
        return path,sha(path.read_bytes())
    oldanchor,oldanchor_hash=anchor('old',old_state)
    newanchor,newanchor_hash=anchor('new',new_state)
    def sign(tag,text,key):
        path=d/(tag+'.txt');signature=d/(tag+'.sig');path.write_text(text)
        cmd('openssl','pkeyutl','-sign','-inkey',key,'-rawin','-in',path,'-out',signature)
        return path,signature
    def deliver(name,pin,challenge,seq,anchor_hash,key):
        body=f'SAPPHON348DELIVERY|1|custodian={pin}|challenge={challenge}|sequence={seq}|anchor_sha256={anchor_hash}|freeze_sha256={f}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign(name,body,key)
    od,os=deliver('old_delivery',oldpin,old_challenge,1,oldanchor_hash,oldkey)
    nd,ns=deliver('new_delivery',newpin,new_challenge,2,newanchor_hash,newkey)
    rotation=f'SAPPHON349ROTATE|1|old_custodian={oldpin}|new_custodian={newpin}|old_challenge={old_challenge}|new_challenge={new_challenge}|old_sequence=1|new_sequence=2|old_anchor_sha256={oldanchor_hash}|new_anchor_sha256={newanchor_hash}|freeze_sha256={f}|old_status=REVOKED_FOR_SUCCESSOR|new_status=CHALLENGE_BOUND|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    rot,ros=sign('rotation',rotation,oldkey)
    rot_again, rns=sign('new_rotation',rotation,newkey)
    args=[rust348,journal,oldanchor,od,os,oldpub,oldpin,old_challenge,newanchor,nd,ns,newpub,newpin,new_challenge,rot,ros,rns,sha(rot.read_bytes()),rust347]
    result=cmd(binary,'verify',*args)
    assert 'DUAL_SIGNED_CONTINUITY_HOLD' in result and 'admission=DENY' in result
    # Independently forged successor signature cannot authorize the original rotation.
    fake=d/'fake.sig'
    cmd('openssl','pkeyutl','-sign','-inkey',impostor,'-rawin','-in',rot,'-out',fake)
    changed=args.copy();changed[16]=fake
    cmd(binary,'verify',*changed,ok=False)
    # No successor history or missing old evidence can be glossed over.
    changed=args.copy();changed[8]=d/'missing-anchor'
    cmd(binary,'verify',*changed,ok=False)
    changed=args.copy();changed[2]=d/'missing-old-anchor'
    cmd(binary,'verify',*changed,ok=False)
    # Old key cannot simply be reused as successor.
    changed=args.copy();changed[12]=oldpin
    cmd(binary,'verify',*changed,ok=False)
    # Rotation receipt cannot be re-pinned without the fixed original digest.
    changed=args.copy();changed[17]='0'*64
    cmd(binary,'verify',*changed,ok=False)
    # Changed future local history rejects original authenticated new anchor.
    journal.write_bytes(old_state)
    cmd(binary,'verify',*args,ok=False)
    journal.write_bytes(new_state)
    # Reversed or stale delivery is not permitted by the monotonic sequence transition.
    changed=args.copy();changed[8]=oldanchor;changed[9]=od;changed[10]=os;changed[11]=oldpub;changed[12]=oldpin;changed[13]=old_challenge
    cmd(binary,'verify',*changed,ok=False)
    # A locally controlled pair of keys passes cryptography, not independent custody.
    assert 'independent_witnesses=0' in result and 'decision=HOLD' in result
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-349","dual_ed25519_transition":"PASS","stale_missing_and_substituted":"REJECTED","independent_custody":"UNVERIFIED","recovery":"HOLD"}\n')
print('SAPPHON349 ROTATION / ANCESTRY / REVOCATION QUALIFICATION PASS; CUSTODY HOLD')
