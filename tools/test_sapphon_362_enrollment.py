#!/usr/bin/env python3
"""SAPPHON-362: real signed trust-root enrollment, revocation, receipt consistency, pin survival."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust361,rust360,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(label):
        private=d/(label+'.private.pem');public=d/(label+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    root_private,root_public,root_pin=key('root')
    a_private,a_public,a_pin=key('custodianA')
    b_private,b_public,b_pin=key('custodianB')
    fake_private,fake_public,fake_pin=key('fakeRoot')
    assert len({root_pin,a_pin,b_pin,fake_pin})==4
    freeze='a'*64;genesis='b'*64;wa='c'*64;wb='d'*64;challenge='e'*64
    history=d/'history360'
    cmd(rust360,'init',history,freeze,genesis,wa,wb)
    genesis_bytes=history.read_bytes()
    body=f'SAPPHON360|1|sequence=1|rotations=2|challenge={"1"*64}|anchor_sha256={"2"*64}|receipt_a_sha256={"3"*64}|receipt_b_sha256={"4"*64}|previous={sha(genesis_bytes)}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    original_history=genesis_bytes+(body+'|sha256='+sha(body.encode())+'\n').encode()
    history.write_bytes(original_history)
    parts=cmd(rust360,'capture',history).splitlines(keepends=True)
    assert len(parts)==3
    anchor=d/'anchor360';anchor.write_text(''.join(parts[:2]))
    anchor_pin=sha(anchor.read_bytes())
    def sign(name,content,private):
        document=d/(name+'.txt');signature=d/(name+'.sig')
        document.write_text(content)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',document,'-out',signature)
        return document,signature
    def custody(name,private,identity,cp=anchor_pin,nonce=challenge):
        content=f'SAPPHON361CUSTODY|1|custodian={identity}|challenge={nonce}|sessions=1|rotations=2|anchor_sha256={cp}|witness_a={wa}|witness_b={wb}|custody=UNVERIFIED_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return sign(name,content,private)
    da,sa=custody('custodyA',a_private,a_pin)
    db,sb=custody('custodyB',b_private,b_pin)
    def enrolled(root=root_pin,a=a_pin,b=b_pin,cp=anchor_pin,nonce=challenge,minimum=1):
        return f'SAPPHON362ENROLL|1|root={root}|custodian_a={a}|custodian_b={b}|witness_a={wa}|witness_b={wb}|challenge={nonce}|minimum_sessions={minimum}|anchor360_sha256={cp}|scope=ROOT_WITNESS_CHECKPOINTS|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    en,ensig=sign('enrollment',enrolled(),root_private)
    enrollment_pin=sha(en.read_bytes())
    args=[history,anchor,anchor_pin,wa,wb,rust360,challenge,'1',da,sa,a_public,a_pin,db,sb,b_public,b_pin,rust361,en,ensig,root_public,root_pin,enrollment_pin,'NONE','NONE']
    def verify(a=args,ok=True):return cmd(binary,'verify',*a,ok=ok)
    assert 'PINNED_ENROLLMENT_AND_READ_ONLY_RECEIPTS_HOLD' in verify()
    assert 'revocation_status=NOT_OBSERVED_NOT_PROVEN_CLEAR' in verify()
    def reject(i,replacement):
        a=args.copy();a[i]=replacement;verify(a,False)
    reject(20,fake_pin) # immutable root pin
    reject(19,fake_public)
    reject(21,'0'*64) # outside enrollment digest
    reject(11,fake_pin)
    reject(15,fake_pin)
    reject(6,'0'*64)
    reject(7,'2') # required highwater
    reject(2,'0'*64)
    reject(17,d/'missing-enrollment')
    reject(8,d/'missing-custody-a')
    reject(12,d/'missing-custody-b')
    reject(16,d/'missing-native361')
    # A correctly root-signed historical revocation of a custodian forces HOLD.
    revoke_body=f'SAPPHON362REVOKE|1|root={root_pin}|custodian={a_pin}|enrollment_sha256={enrollment_pin}|challenge={challenge}|epoch=1|reason=KEY_RETIRED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    revoked,rev_sig=sign('revocation',revoke_body,root_private)
    altered=args.copy();altered[22]=revoked;altered[23]=rev_sig;verify(altered,False)
    altered=args.copy();altered[22]=revoked;altered[23]=d/'missing-signature';verify(altered,False)
    altered=args.copy();altered[22]=revoked;altered[23]=ensig;verify(altered,False)
    # Replace original enrollment, even with a genuine signature by the same root.
    forged_en,forged_sig=sign('replacement',enrolled(a=fake_pin),root_private)
    altered=args.copy();altered[17]=forged_en;altered[18]=forged_sig;verify(altered,False)
    # Fixed enrollment pin is essential: same controller can re-sign and repin alternatives,
    # but cannot make that change pass with the ORIGINAL supplied enrollment digest.
    altered=args.copy();altered[17]=forged_en;altered[18]=forged_sig;altered[21]=sha(forged_en.read_bytes())
    verify(altered,False)
    # Locally internally valid rollback is detected against frozen original checkpoint.
    history.write_bytes(genesis_bytes);verify(ok=False)
    # Rehash a fork, still detectable against the fixed historical checkpoint.
    rewritten=body.replace('challenge='+'1'*64,'challenge='+'9'*64)
    history.write_bytes(genesis_bytes+(rewritten+'|sha256='+sha(rewritten.encode())+'\n').encode())
    verify(ok=False)
    history.write_bytes(original_history)
    anchor.write_bytes(anchor.read_bytes()[:-1]);verify(ok=False)
    anchor.write_text(''.join(parts[:2]))
    da.write_text(da.read_text().replace('sessions=1','sessions=2'));verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-362","root_signed_enrollment":"PASS","native_signed_receipts":"PASS","signed_key_revocation":"REJECTED","historical_rollback":"REJECTED","external_retrieval":"NOT_IMPLEMENTED_LOCAL_FILES_ONLY","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON-362 pinned root-signed enrollment and historical signed receipts PASS; independent custody HOLD')
