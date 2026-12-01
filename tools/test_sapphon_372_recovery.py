#!/usr/bin/env python3
"""SAPPHON-372 complete historical signed-evidence recovery, not external custody."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust371,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*args,ok=True):
    p=subprocess.run([str(v) for v in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        call('openssl','genpkey','-algorithm','Ed25519','-out',private)
        call('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    priv_a,pub_a,a=key('custodianA')
    priv_b,pub_b,b=key('custodianB')
    _,impostor_pub,impostor=key('impostor')
    root='a'*64;enroll='b'*64
    ledger=d/'registry371'
    archive=d/'historical_receipts'
    archive.mkdir()
    call(rust371,'init',ledger,root,enroll,a,b)
    genesis=ledger.read_bytes()
    def receipts(i,epochs,challenge,checkpoint):
        digests=[]
        for role,private,key,pin in [('a',priv_a,pub_a,a),('b',priv_b,pub_b,b)]:
            text=f'SAPPHON370FINALITY|1|custodian={pin}|challenge={challenge}|epochs={epochs}|anchor369_sha256={checkpoint}|root={root}|enrollment367={enroll}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
            prefix=archive/f'{i:06}.{role}'
            doc=archive/f'{i:06}.{role}.receipt'
            sig=archive/f'{i:06}.{role}.sig'
            public=archive/f'{i:06}.{role}.pub'
            doc.write_text(text)
            public.write_bytes(key.read_bytes())
            call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
            digests.append(sha(doc.read_bytes()))
        return digests
    def row(prev,index,epoch,challenge,checkpoint,ra,rb):
        previous=sha(prev) if index==1 else prev.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
        body=f'SAPPHON371|1|sequence={index}|epochs={epoch}|challenge={challenge}|checkpoint369_sha256={checkpoint}|claim_a_sha256={ra}|claim_b_sha256={rb}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return prev+(body+'|sha256='+sha(body.encode())+'\n').encode()
    nonce1='c'*64;cp1='d'*64
    ra1,rb1=receipts(1,1,nonce1,cp1)
    one=row(genesis,1,1,nonce1,cp1,ra1,rb1)
    ledger.write_bytes(one)
    captured=call(rust371,'capture',ledger).splitlines(keepends=True)
    assert len(captured)==3
    anchor=d/'historical371'
    anchor.write_text(''.join(captured[:2]))
    original_pin=sha(anchor.read_bytes())
    assert captured[2].strip()=='OUTSIDE_SHA256|'+original_pin
    args=[ledger,anchor,original_pin,root,enroll,a,b,rust371,archive,'1']
    def verify(params=args,ok=True):return call(binary,'verify',*params,ok=ok)
    assert 'signature_checks=2' in verify()
    nonce2='e'*64;cp2='f'*64
    ra2,rb2=receipts(2,2,nonce2,cp2)
    two=row(one,2,2,nonce2,cp2,ra2,rb2)
    ledger.write_bytes(two)
    assert 'historical_records=2|pinned_records=1|signature_checks=4' in verify()
    def mutate(path,changed):
        original=path.read_bytes()
        path.write_bytes(changed)
        verify(ok=False)
        path.write_bytes(original)
    mutate(archive/'000001.a.receipt',(archive/'000001.a.receipt').read_bytes().replace(b'epochs=1',b'epochs=2'))
    mutate(archive/'000001.a.sig',b'0'*64)
    mutate(archive/'000001.b.pub',impostor_pub.read_bytes())
    mutate(archive/'000002.b.receipt',(archive/'000002.b.receipt').read_bytes().replace(b'decision=HOLD',b'decision=PASS'))
    mutate(archive/'000002.a.sig',b'')
    # Missing historic evidence cannot be substituted by a plausible digest or live keys.
    first_sig=archive/'000001.b.sig'
    backup=first_sig.read_bytes();first_sig.unlink();verify(ok=False);first_sig.write_bytes(backup)
    # An intact signed archive cannot authenticate a rolled-back local history below the fixed highwater.
    ledger.write_bytes(genesis);verify(ok=False)
    # Coherently rehashed alternate ancestry contradicts the fixed original checkpoint.
    body=one.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    rewritten=body.replace('challenge='+nonce1,'challenge='+'9'*64)
    fork=genesis+(rewritten+'|sha256='+sha(rewritten.encode())+'\n').encode()
    ledger.write_bytes(fork)
    assert 'records=1' in call(rust371,'audit',ledger,root,enroll,a,b)
    verify(ok=False)
    # All pins and files are still source-owned: full coordinated repinning can be self-consistent.
    new_nonce='9'*64
    mutated_ra,mutated_rb=receipts(1,1,new_nonce,cp1)
    replacement=row(genesis,1,1,new_nonce,cp1,mutated_ra,mutated_rb)
    ledger.write_bytes(replacement)
    repinned=call(rust371,'capture',ledger).splitlines(keepends=True)
    anchor.write_text(''.join(repinned[:2]))
    alternative_pin=sha(anchor.read_bytes())
    altered=args.copy();altered[2]=alternative_pin
    assert 'signature_checks=2' in verify(altered)
    # Retaining the original fixed digest still detects this controlled fork.
    verify(ok=False)
    ledger.write_bytes(two)
    anchor.write_text(''.join(captured[:2]))
    ra1,rb1=receipts(1,1,nonce1,cp1)
    assert 'signature_checks=4' in verify()
    altered=args.copy();altered[9]='3'
    verify(altered,False)
    altered=args.copy();altered[2]='0'*64
    verify(altered,False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-372","historical_signed_records":2,"reverified_ed25519_signatures":4,"missing_original_receipt":"REJECTED","altered_signature":"REJECTED","substituted_public_key":"REJECTED","fixed_pin_rollback":"REJECTED","historical_fork":"REJECTED","coordinated_repin":"NOT_PREVENTED","historical_retrieval":"LOCAL_ARCHIVE_ONLY","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON372 complete historical Ed25519 receipt readback and native signature re-verification PASS; external custody HOLD')
