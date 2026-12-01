#!/usr/bin/env python3
"""SAPPHON-369 root-enrolled Ed25519 custody sessions and frozen-prefix adversarial tests."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust368,rust367,evidence=sys.argv[1:]
def sha(data):return hashlib.sha256(data).hexdigest()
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
    authority_private,authority_pub,authority=key('enrollment_authority')
    a_private,a_pub,a_pin=key('custodian_a')
    b_private,b_pub,b_pin=key('custodian_b')
    imp_private,imp_pub,imp_pin=key('substitution')
    root='a'*64;enroll='b'*64;sa='c'*64;sb='d'*64;wa='e'*64;wb='f'*64
    source=d/'registry367'
    call(rust367,'init',source,root,enroll,wa,wb,sa,sb)
    genesis=source.read_bytes()
    def extend(before,seq,sessions,nonce,checkpoint,ha,hb):
        previous=sha(before) if seq==1 else before.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
        body=f'SAPPHON367|1|sequence={seq}|sessions={sessions}|challenge={nonce}|checkpoint365_sha256={checkpoint}|receipt_a_sha256={ha}|receipt_b_sha256={hb}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return before+(body+'|sha256='+sha(body.encode())+'\n').encode()
    one=extend(genesis,1,1,'1'*64,'2'*64,'3'*64,'4'*64)
    two=extend(one,2,2,'5'*64,'6'*64,'7'*64,'8'*64)
    def source_checkpoint(name,state):
        source.write_bytes(state)
        lines=call(rust367,'capture',source).splitlines(keepends=True)
        assert len(lines)==3
        doc=d/(name+'.anchor367')
        doc.write_text(''.join(lines[:2]))
        assert lines[2].strip()==f'OUTSIDE_SHA256|{sha(doc.read_bytes())}'
        return doc,sha(doc.read_bytes())
    cp1,pin1=source_checkpoint('one',one)
    cp2,pin2=source_checkpoint('two',two)
    def sign(name,content,private):
        doc=d/(name+'.txt');sig=d/(name+'.sig')
        doc.write_text(content)
        call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    def signed_session(name,nonce,n,cp,pin):
        enrolltext=f'SAPPHON368ENROLL|1|root={root}|enrollment367={enroll}|signer_a={sa}|signer_b={sb}|custodian_a={a_pin}|custodian_b={b_pin}|challenge={nonce}|checkpoint367_sha256={pin}|minimum_records={n}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        enroll_doc,enroll_sig=sign(name+'_enroll',enrolltext,authority_private)
        frozen=sha(enroll_doc.read_bytes())
        def acknowledgment(label,identity,private):
            text=f'SAPPHON368CUSTODY|1|custodian={identity}|challenge={nonce}|records={n}|checkpoint367_sha256={pin}|enrollment368_sha256={frozen}|root={root}|channel=LOCAL_FILE_FIXTURE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
            return sign(label,text,private)
        ar,asig=acknowledgment(name+'_a',a_pin,a_private)
        br,bsig=acknowledgment(name+'_b',b_pin,b_private)
        return (enroll_doc,enroll_sig,ar,asig,br,bsig)
    nonce1='9'*64;nonce2='0'*64
    batch1=signed_session('one',nonce1,1,cp1,pin1)
    batch2=signed_session('two',nonce2,2,cp2,pin2)
    ledger=d/'custody369'
    fixed=[ledger,root,enroll,sa,sb,a_pin,b_pin,authority]
    assert 'INITIALIZED' in call(binary,'init',*fixed)
    def record(nonce,n,cp,pin,batch,puba=a_pub,pubb=b_pub,ok=True):
        ed,es,ar,asig,br,bsig=batch
        return call(binary,'record',*fixed,rust368,rust367,source,cp,pin,nonce,str(n),ed,es,authority_pub,ar,asig,puba,br,bsig,pubb,ok=ok)
    source.write_bytes(one)
    assert 'acknowledgments=1|highwater=1' in record(nonce1,1,cp1,pin1,batch1)
    saved1=ledger.read_bytes()
    record(nonce1,1,cp1,pin1,batch1,ok=False)
    assert ledger.read_bytes()==saved1
    captured=call(binary,'capture',ledger).splitlines(keepends=True)
    assert len(captured)==3
    anchor=d/'original369'
    anchor.write_text(''.join(captured[:2]))
    pin369=sha(anchor.read_bytes())
    assert captured[2].strip()=='OUTSIDE_SHA256|'+pin369
    assert 'pinned_acknowledgments=1|current_acknowledgments=1' in call(binary,'compare',ledger,anchor,pin369,a_pin,b_pin)
    source.write_bytes(two)
    assert 'acknowledgments=2|highwater=2' in record(nonce2,2,cp2,pin2,batch2)
    saved2=ledger.read_bytes()
    assert 'pinned_acknowledgments=1|current_acknowledgments=2' in call(binary,'compare',ledger,anchor,pin369,a_pin,b_pin)
    record(nonce2,2,cp2,pin2,batch2,ok=False)
    # Legitimate signatures cannot admit stale source-owned highwater.
    newnonce='a'*64
    stale_batch=signed_session('stale',newnonce,1,cp1,pin1)
    source.write_bytes(one)
    record(newnonce,1,cp1,pin1,stale_batch,ok=False)
    source.write_bytes(two)
    # A valid signing identity mismatch is never allowed.
    new_batch=signed_session('new', 'b'*64,2,cp2,pin2)
    record('b'*64,2,cp2,pin2,new_batch,pubb=imp_pub,ok=False)
    assert ledger.read_bytes()==saved2
    # Local rollback and cryptographically coherent fork contradict original outside highwater.
    ledger.write_bytes(saved1.splitlines(keepends=True)[0])
    call(binary,'compare',ledger,anchor,pin369,a_pin,b_pin,ok=False)
    header=saved1.decode().splitlines(keepends=True)[0]
    row=saved1.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    rewrite=row.replace('challenge='+nonce1,'challenge='+'7'*64)
    ledger.write_bytes((header+rewrite+'|sha256='+sha(rewrite.encode())+'\n').encode())
    assert 'acknowledgments=1' in call(binary,'audit',*fixed)
    call(binary,'compare',ledger,anchor,pin369,a_pin,b_pin,ok=False)
    # Coordinated replacement of both the local chain and expected outside pin remains possible.
    substitute=call(binary,'capture',ledger).splitlines(keepends=True)
    anchor.write_text(''.join(substitute[:2]))
    assert 'CALLER_SUPPLIED_UNVERIFIED' in call(binary,'compare',ledger,anchor,sha(anchor.read_bytes()),a_pin,b_pin)
    ledger.write_bytes(saved2);anchor.write_text(''.join(captured[:2]))
    call(binary,'compare',ledger,anchor,'0'*64,a_pin,b_pin,ok=False)
    call(binary,'compare',ledger,anchor,pin369,b_pin,a_pin,ok=False)
    ledger.write_bytes(saved2[:-1]);call(binary,'audit',*fixed,ok=False)
    ledger.write_bytes(saved2)
    lock=pathlib.Path(str(ledger)+'.lock')
    lock.write_text('busy');call(binary,'audit',*fixed,ok=False);lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-369","native_signed_custody_sessions":2,"replayed_challenge":"REJECTED","stale_highwater":"REJECTED","substituted_signer":"REJECTED","historical_rollback":"REJECTED","historical_fork":"REJECTED","coordinated_pin_replacement":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON369 dual signed custody sessions, cross-session replay and fixed historical highwater PASS; independent custody HOLD')
