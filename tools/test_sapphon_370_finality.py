#!/usr/bin/env python3
"""SAPPHON-370: two signed historical custodians, immutable caller pin, forks and repin."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust369,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(v) for v in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        priv=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    ak,ap,a=key('custodianA')
    bk,bp,b=key('custodianB')
    fk,fp,fi=key('impostor')
    root='a'*64;enroll='b'*64;sa='c'*64;sb='d'*64;authority='e'*64
    log=d/'custody369'
    cmd(rust369,'init',log,root,enroll,sa,sb,a,b,authority)
    genesis=log.read_bytes()
    def entry(previous,index,records,challenge,checkpoint,enrollhash,ack_a,ack_b):
        prior=sha(previous) if index==1 else previous.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
        body=f'SAPPHON369|1|sequence={index}|records={records}|challenge={challenge}|checkpoint367_sha256={checkpoint}|enrollment368_sha256={enrollhash}|ack_a_sha256={ack_a}|ack_b_sha256={ack_b}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return previous+(body+'|sha256='+sha(body.encode())+'\n').encode()
    one=entry(genesis,1,1,'1'*64,'2'*64,'3'*64,'4'*64,'5'*64)
    two=entry(one,2,2,'6'*64,'7'*64,'8'*64,'9'*64,'0'*64)
    def historical(name,content):
        log.write_bytes(content)
        capture=cmd(rust369,'capture',log).splitlines(keepends=True)
        assert len(capture)==3
        path=d/(name+'.anchor369');path.write_text(''.join(capture[:2]))
        pin=sha(path.read_bytes())
        assert capture[2].strip()=='OUTSIDE_SHA256|'+pin
        return path,pin
    cp1,pin1=historical('first',one)
    cp2,pin2=historical('second',two)
    challenge='f'*64
    def signed(name,private,identity,cp=pin1,epochs=1,nonce=challenge,claimed_root=root,claimed_enroll=enroll):
        raw=f'SAPPHON370FINALITY|1|custodian={identity}|challenge={nonce}|epochs={epochs}|anchor369_sha256={cp}|root={claimed_root}|enrollment367={claimed_enroll}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.receipt');sig=d/(name+'.sig');doc.write_text(raw)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    ra,sa1=signed('a',ak,a)
    rb,sb1=signed('b',bk,b)
    def verify(cp=cp1,pin=pin1,nonce=challenge,minimum='1',x=ra,xsig=sa1,xkey=ap,y=rb,ysig=sb1,ykey=bp,ok=True):
        return cmd(binary,'verify',log,cp,pin,root,enroll,a,b,rust369,nonce,minimum,x,xsig,xkey,y,ysig,ykey,ok=ok)
    log.write_bytes(one)
    assert 'TWO_SIGNED_HISTORICAL_CUSTODIANS_HOLD' in verify()
    assert 'SIGNED_CUSTODIAN_FINALITY_AGREEMENT_HOLD' in cmd(binary,'compare',ra,sa1,ap,a,rb,sb1,bp,b)
    # Later history retains the original pinned prefix.
    log.write_bytes(two)
    assert 'pinned_epochs=1' in verify()
    conflict,csig=signed('conflictingB',bk,b,cp='9'*64)
    verify(y=conflict,ysig=csig,ok=False)
    cmd(binary,'compare',ra,sa1,ap,a,conflict,csig,bp,b,ok=False)
    stale,stalesig=signed('staleB',bk,b,epochs=0)
    verify(y=stale,ysig=stalesig,ok=False)
    verify(minimum='2',ok=False)
    verify(pin='0'*64,ok=False)
    verify(nonce='0'*64,ok=False)
    verify(ykey=fp,ok=False)
    verify(y=d/'missing-receipt',ok=False)
    verify(y=ra,ysig=sa1,ykey=ap,ok=False)
    otherroot,othersig=signed('otherroot',bk,b,claimed_root='9'*64)
    verify(y=otherroot,ysig=othersig,ok=False)
    # A complete log rollback is locally valid but rejected by original pinned highwater.
    log.write_bytes(genesis)
    verify(ok=False)
    # A coherent rewritten first epoch cannot satisfy original fixed checkpoint.
    first_row=one.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    fork_body=first_row.replace('challenge='+'1'*64,'challenge='+'8'*64)
    log.write_bytes(genesis+(fork_body+'|sha256='+sha(fork_body.encode())+'\n').encode())
    assert 'acknowledgments=1' in cmd(rust369,'audit',log,root,enroll,sa,sb,a,b,authority)
    verify(ok=False)
    # Full coordinated pin substitution constructs an alternate, locally verifiable world.
    newcap=cmd(rust369,'capture',log).splitlines(keepends=True)
    cp1.write_text(''.join(newcap[:2]))
    repin=sha(cp1.read_bytes())
    ar,ars=signed('repoint_a',ak,a,cp=repin)
    br,brs=signed('repoint_b',bk,b,cp=repin)
    assert 'TWO_SIGNED_HISTORICAL_CUSTODIANS_HOLD' in verify(pin=repin,x=ar,xsig=ars,y=br,ysig=brs)
    cp1.write_text(''.join(cmd(rust369,'capture',log).splitlines(keepends=True)[:2]))
    log.write_bytes(two)
    cmd(binary,'verify',log,cp2,'0'*64,root,enroll,a,b,rust369,challenge,'1',ra,sa1,ap,rb,sb1,bp,ok=False)
    # Missing signature cannot be substituted by a new valid key with its own signature.
    stranger,strangersig=signed('stranger',fk,fi)
    verify(y=stranger,ysig=strangersig,ykey=fp,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-370","signed_custodians":2,"fixed_highwater_comparison":"PASS","signed_conflict":"REJECTED","rollback":"REJECTED","fork":"REJECTED","coordinated_repin":"NOT_PREVENTED","remote_custody":"UNVERIFIED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON370 two Ed25519 custodians, original pinned history PASS, independent custody HOLD')
