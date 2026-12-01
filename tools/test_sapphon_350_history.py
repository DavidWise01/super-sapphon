#!/usr/bin/env python3
"""Real Ed25519 predecessor 349 and cumulative revocation ledger negative qualification."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust349,rust348,rust347,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],text=True,capture_output=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(tag):
        priv=d/(tag+'.private.pem');pub=d/(tag+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    oldpriv,oldpub,oldpin=key('old')
    newpriv,newpub,newpin=key('new')
    freeze='a'*64;oldc='b'*64;newc='c'*64
    journal=d/'journal346'
    header=f'SAPPHON346JOURNAL|1|freeze_sha256={freeze}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    def extend(raw,epoch,challenge):
        n=len(raw.splitlines())
        prev=sha(raw) if n==1 else raw.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        body=f'SAPPHON346|1|sequence={n}|epoch={epoch}|challenge={challenge}|attestation_sha256={"d"*64}|previous={prev}|freeze_sha256={freeze}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return raw+(body+'|sha256='+sha(body.encode())+'\n').encode()
    one=extend(header,10,'e'*64)
    two=extend(one,11,'f'*64)
    def capture(name,raw):
        journal.write_bytes(raw)
        lines=cmd(rust347,'capture',journal).splitlines(keepends=True)
        p=d/(name+'.anchor');p.write_text(''.join(lines[:2]))
        return p,sha(p.read_bytes())
    oldanchor,oldhash=capture('old',one)
    newanchor,newhash=capture('new',two)
    def sign(name,body,priv):
        path=d/(name+'.txt');sig=d/(name+'.sig')
        path.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',priv,'-rawin','-in',path,'-out',sig)
        return path,sig
    def delivered(name,pin,c,seq,head,priv):
        body=f'SAPPHON348DELIVERY|1|custodian={pin}|challenge={c}|sequence={seq}|anchor_sha256={head}|freeze_sha256={freeze}|custody=EXTERNAL_CONTROL_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign(name,body,priv)
    od,os=delivered('old_delivery',oldpin,oldc,1,oldhash,oldpriv)
    nd,ns=delivered('new_delivery',newpin,newc,2,newhash,newpriv)
    rotate=f'SAPPHON349ROTATE|1|old_custodian={oldpin}|new_custodian={newpin}|old_challenge={oldc}|new_challenge={newc}|old_sequence=1|new_sequence=2|old_anchor_sha256={oldhash}|new_anchor_sha256={newhash}|freeze_sha256={freeze}|old_status=REVOKED_FOR_SUCCESSOR|new_status=CHALLENGE_BOUND|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    rp,ros=sign('rotation',rotate,oldpriv)
    _,rns=sign('rotation-new',rotate,newpriv)
    journal.write_bytes(two)
    registry=d/'registry350'
    assert 'INITIALIZED' in cmd(binary,'init',registry,freeze,oldpin)
    args=[registry,freeze,oldpin,rust349,rust348,journal,oldanchor,od,os,oldpub,oldpin,oldc,newanchor,nd,ns,newpub,newpin,newc,rp,ros,rns,sha(rp.read_bytes()),rust347]
    assert 'RECORDED_SOURCE_OWNED' in cmd(binary,'append',*args)
    audit=cmd(binary,'audit',registry,freeze,oldpin)
    assert 'rotations=1' in audit and f'active_custodian={newpin}' in audit
    baseline=registry.read_bytes()
    cmd(binary,'append',*args,ok=False)
    assert registry.read_bytes()==baseline
    # A new genesis key cannot reinterpret a committed historical record.
    cmd(binary,'audit',registry,freeze,newpin,ok=False)
    cmd(binary,'init',registry,freeze,oldpin,ok=False)
    # Native parent cannot be skipped, and pending file cannot be appended.
    changed=args.copy();changed[3]='/missing/native349'
    cmd(binary,'append',*changed,ok=False)
    # Wrong expected external transition SHA256 must fail.
    changed=args.copy();changed[-2]='0'*64
    cmd(binary,'append',*changed,ok=False)
    registry.write_bytes(baseline[:-1])
    cmd(binary,'audit',registry,freeze,oldpin,ok=False)
    registry.write_bytes(baseline)
    registry.with_suffix('.lock').write_text('busy')
    cmd(binary,'audit',registry,freeze,oldpin,ok=False)
    registry.with_suffix('.lock').unlink()
    # Source-owned rollback to the original header remains well-formed locally.
    registry.write_bytes(baseline.splitlines(keepends=True)[0])
    assert 'rotations=0' in cmd(binary,'audit',registry,freeze,oldpin)
    registry.write_bytes(baseline)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-350","native_dual_signed_transition":"PASS","replay_and_corruption":"REJECTED","source_owned_rollback":"UNDETECTED_WITHOUT_OUTSIDE_PIN","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-350 native transition, revocation replay, broken ancestry PASS; independent custody HOLD')
