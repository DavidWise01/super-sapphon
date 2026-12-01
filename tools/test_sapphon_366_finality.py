#!/usr/bin/env python3
"""SAPPHON-366 two real signed claims vs retained SAPPHON-365 prefix, simulated custody."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust365,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t)
    def key(label):
        private=d/(label+'.private.pem');pub=d/(label+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    priv_a,pub_a,pin_a=key('finality_a')
    priv_b,pub_b,pin_b=key('finality_b')
    priv_impostor,pub_impostor,pin_impostor=key('impostor')
    root='a'*64;enroll='b'*64;wa='c'*64;wb='d'*64;challenge='e'*64
    registry=d/'history365'
    cmd(rust365,'init',registry,root,enroll,wa,wb)
    genesis=registry.read_bytes()
    body=f'SAPPHON365|1|sequence=1|revocations=2|challenge={"1"*64}|checkpoint_sha256={"2"*64}|receipt_a_sha256={"3"*64}|receipt_b_sha256={"4"*64}|previous={sha(genesis)}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    first=genesis+(body+'|sha256='+sha(body.encode())+'\n').encode()
    registry.write_bytes(first)
    lines=cmd(rust365,'capture',registry).splitlines(keepends=True)
    assert len(lines)==3
    checkpoint=d/'outside365';checkpoint.write_text(''.join(lines[:2]))
    outside=sha(checkpoint.read_bytes())
    assert lines[2].strip()==f'OUTSIDE_SHA256|{outside}'
    def signed(name,private,identity,history_pin=outside,nonce=challenge,sessions=1,revocations='2',original_root=root):
        statement=f'SAPPHON366FINALITY|1|signer={identity}|challenge={nonce}|sessions={sessions}|revocations={revocations}|anchor365_sha256={history_pin}|root={original_root}|enrollment_sha256={enroll}|witness_a={wa}|witness_b={wb}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.txt');sig=d/(name+'.sig');doc.write_text(statement)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    ra,sa=signed('claim_a',priv_a,pin_a);rb,sb=signed('claim_b',priv_b,pin_b)
    def verify(x=ra,xs=sa,xpub=pub_a,xpin=pin_a,y=rb,ys=sb,ypub=pub_b,ypin=pin_b,expected=outside,nonce=challenge,min_sessions='1',ok=True):
        return cmd(binary,'verify',registry,checkpoint,expected,root,enroll,wa,wb,rust365,nonce,min_sessions,x,xs,xpub,xpin,y,ys,ypub,ypin,ok=ok)
    assert 'TWO_SIGNED_HISTORICAL_FINALITY_RECEIPTS_HOLD' in verify()
    assert 'TWO_SIGNED_FINALITY_CLAIMS_MATCH_HOLD' in cmd(binary,'compare',ra,sa,pub_a,pin_a,rb,sb,pub_b,pin_b)
    conflict,sc=signed('contradictory',priv_b,pin_b,'9'*64)
    verify(y=conflict,ys=sc,ok=False)
    cmd(binary,'compare',ra,sa,pub_a,pin_a,conflict,sc,pub_b,pin_b,ok=False)
    stale,ss=signed('stale',priv_b,pin_b,outside,challenge,0,'NONE')
    verify(y=stale,ys=ss,ok=False)
    verify(min_sessions='2',ok=False)
    verify(expected='0'*64,ok=False)
    verify(nonce='0'*64,ok=False)
    verify(ypub=pub_impostor,ok=False)
    verify(ypin=pin_impostor,ok=False)
    verify(y=d/'missing',ok=False)
    verify(y=ra,ys=sa,ypub=pub_a,ypin=pin_a,ok=False)
    # Correctly signed but substituted original-root enrollment cannot pass original contract.
    changed,changed_sig=signed('different_root',priv_b,pin_b,original_root='7'*64)
    verify(y=changed,ys=changed_sig,ok=False)
    registry.write_bytes(genesis)
    verify(ok=False)
    # A coherent alternate local history is rejected by the unchanged original pinned checkpoint.
    changed_body=body.replace('challenge='+'1'*64,'challenge='+'8'*64)
    registry.write_bytes(genesis+(changed_body+'|sha256='+sha(changed_body.encode())+'\n').encode())
    assert 'sessions=1' in cmd(rust365,'audit',registry,root,enroll,wa,wb)
    verify(ok=False)
    # If local controller repins all custody receipts and original checkpoint, it can forge another world.
    alternative=cmd(rust365,'capture',registry).splitlines(keepends=True)
    checkpoint.write_text(''.join(alternative[:2]))
    repin=sha(checkpoint.read_bytes())
    ara,asa=signed('repin_a',priv_a,pin_a,repin)
    arb,asb=signed('repin_b',priv_b,pin_b,repin)
    assert 'TWO_SIGNED_HISTORICAL_FINALITY_RECEIPTS_HOLD' in verify(x=ara,xs=asa,y=arb,ys=asb,expected=repin)
    registry.write_bytes(first);checkpoint.write_text(''.join(lines[:2]))
    ra.write_text(ra.read_text().replace('sessions=1','sessions=2'))
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-366","real_ed25519_signers":2,"signed_conflicts":"REJECTED","fixed_pin_rollback":"REJECTED","historical_fork":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON366 dual signed historical witness finality PASS; independent custody HOLD')
