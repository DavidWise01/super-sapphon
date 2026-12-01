#!/usr/bin/env python3
"""SAPPHON-374: authentic local two-custodian responses, no proven independent custody."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust373,rust372,rust371,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);archive=d/'archive';archive.mkdir()
    def key(name):
        priv=d/(name+'.priv.pem');pub=d/(name+'.pub.pem')
        run('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        run('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    ka,pa,a=key('custodian_a')
    kb,pb,b=key('custodian_b')
    attacker_priv,attacker_pub,attacker_id=key('impostor')
    root='a'*64;enroll='b'*64
    history=d/'history371'
    run(rust371,'init',history,root,enroll,a,b)
    genesis=history.read_bytes()
    def receipts(epoch,nonce,checkpoint):
        digests=[]
        for role,private,pub,pin in [('a',ka,pa,a),('b',kb,pb,b)]:
            text=f'SAPPHON370FINALITY|1|custodian={pin}|challenge={nonce}|epochs={epoch}|anchor369_sha256={checkpoint}|root={root}|enrollment367={enroll}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
            doc=archive/f'{epoch:06}.{role}.receipt'
            sig=archive/f'{epoch:06}.{role}.sig'
            public=archive/f'{epoch:06}.{role}.pub'
            doc.write_text(text);public.write_bytes(pub.read_bytes())
            run('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
            digests.append(sha(doc.read_bytes()))
        return digests
    def append(before,epoch,nonce,checkpoint,ra,rb):
        previous=sha(before) if epoch==1 else before.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        row=f'SAPPHON371|1|sequence={epoch}|epochs={epoch}|challenge={nonce}|checkpoint369_sha256={checkpoint}|claim_a_sha256={ra}|claim_b_sha256={rb}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return before+(row+'|sha256='+sha(row.encode())+'\n').encode()
    nonce1='c'*64;nonce2='e'*64;cp1='d'*64;cp2='f'*64
    ra1,rb1=receipts(1,nonce1,cp1)
    first=append(genesis,1,nonce1,cp1,ra1,rb1);history.write_bytes(first)
    history_lines=run(rust371,'capture',history).splitlines(keepends=True)
    assert len(history_lines)==3
    anchor=d/'original371'
    anchor.write_text(''.join(history_lines[:2]))
    pin371=sha(anchor.read_bytes())
    ra2,rb2=receipts(2,nonce2,cp2)
    second=append(first,2,nonce2,cp2,ra2,rb2);history.write_bytes(second)
    def manifest_capture(count):
        lines=run(binary if False else rust373,'capture',archive,str(count),root,enroll,a,b).splitlines(keepends=True)
        assert lines[-1].startswith('OUTSIDE_SHA256|')
        m=d/'manifest373';m.write_text(''.join(lines[:-1]))
        pin=sha(m.read_bytes())
        assert lines[-1].strip()=='OUTSIDE_SHA256|'+pin
        return m,pin
    manifest,pin373=manifest_capture(2)
    challenge='1'*64
    def signed(name,private,identity,nonce=challenge,archive_pin=pin373,history_pin=pin371,records=2):
        text=f'SAPPHON374CUSTODY|1|custodian={identity}|challenge={nonce}|archive373_sha256={archive_pin}|anchor371_sha256={history_pin}|root={root}|enrollment367={enroll}|records={records}|retention=CLAIMED_NOT_INDEPENDENTLY_VERIFIED|transport=LOCAL_FILE_FIXTURE|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.response');sig=d/(name+'.sig');doc.write_text(text)
        run('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    doca,siga=signed('response_a',ka,a);docb,sigb=signed('response_b',kb,b)
    args=[history,anchor,pin371,root,enroll,a,b,rust373,rust372,rust371,archive,'2',manifest,pin373,challenge,doca,siga,pa,docb,sigb,pb]
    def verify(params=args,ok=True):return run(binary,'verify',*params,ok=ok)
    assert 'TWO_SIGNED_CUSTODIAN_CHALLENGES_WITH_FROZEN_ARCHIVE_HOLD' in verify()
    assert 'SIGNED_CUSTODIAN_CHALLENGE_AGREEMENT_HOLD' in run(binary,'compare',doca,siga,pa,a,docb,sigb,pb,b)
    def changed(index,value):
        arr=args.copy();arr[index]=value;verify(arr,False)
    changed(2,'0'*64)
    changed(13,'0'*64)
    changed(14,'0'*64)  # old challenge responses fail fresh nonce
    changed(11,'3')
    changed(17,attacker_pub)
    changed(20,attacker_pub)
    changed(18,d/'missing_b_receipt')
    changed(19,d/'missing_b_signature')
    changed(15,docb) # duplicated custodian identity
    conflict,c_sig=signed('conflict_b',kb,b,archive_pin='9'*64)
    arr=args.copy();arr[18]=conflict;arr[19]=c_sig;verify(arr,False)
    run(binary,'compare',doca,siga,pa,a,conflict,c_sig,pb,b,ok=False)
    # Current compromised key can sign anything; unchanged archive commitment catches tampering.
    archive_path=archive/'000001.a.receipt'
    original_receipt=archive_path.read_bytes()
    archive_path.write_bytes(original_receipt.replace(b'epochs=1',b'epochs=2'))
    verify(ok=False)
    archive_path.write_bytes(original_receipt)
    history.write_bytes(genesis)
    verify(ok=False)
    history.write_bytes(second)
    # Full controlled repinning can produce a second coherent world, never external finality.
    other='9'*64
    # Rewrite archive first epoch and full source history, then replace both pins and signed responses.
    ra1b,rb1b=receipts(1,other,cp1)
    new_first=append(genesis,1,other,cp1,ra1b,rb1b)
    history.write_bytes(new_first)
    new_anchor=run(rust371,'capture',history).splitlines(keepends=True)
    anchor.write_text(''.join(new_anchor[:2]))
    other_history_pin=sha(anchor.read_bytes())
    new_manifest,other_manifest_pin=manifest_capture(1)
    ca,cas=signed('repin_a',ka,a,archive_pin=other_manifest_pin,history_pin=other_history_pin,records=1)
    cb,cbs=signed('repin_b',kb,b,archive_pin=other_manifest_pin,history_pin=other_history_pin,records=1)
    attack=args.copy()
    attack[2]=other_history_pin
    attack[11]='1'
    attack[13]=other_manifest_pin
    attack[15]=ca;attack[16]=cas;attack[18]=cb;attack[19]=cbs
    assert 'cryptographic_custodians=2' in verify(attack)
    verify(ok=False) # original expected commitments cannot authenticate the alternate world
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-374","source_owned_ed25519_custodians":2,"historical_archive_epochs":2,"valid_challenge":"PASS","replayed_old_challenge":"REJECTED","conflicting_signed_claims":"REJECTED","missing_response":"REJECTED","tampered_archive":"REJECTED","rollback":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON374 signed custodian challenges and frozen historical archive PASS; independent custody HOLD')
