#!/usr/bin/env python3
"""SAPPHON-367 two signed finality sessions, original pin, replay/fork/rollback."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust366,rust365,evidence=sys.argv[1:]
def sha(data):return hashlib.sha256(data).hexdigest()
def call(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem');public=d/(name+'.public.pem')
        call('openssl','genpkey','-algorithm','Ed25519','-out',private)
        call('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    private_a,public_a,signer_a=key('finality_a')
    private_b,public_b,signer_b=key('finality_b')
    impostor,impostor_pub,impostor_pin=key('impostor')
    root='a'*64;enroll='b'*64;wa='c'*64;wb='d'*64
    witness_history=d/'history365'
    call(rust365,'init',witness_history,root,enroll,wa,wb)
    genesis365=witness_history.read_bytes()
    def append365(prev,sequence,revocations,challenge,cp,a,b):
        previous=sha(prev) if sequence==1 else prev.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        row=f'SAPPHON365|1|sequence={sequence}|revocations={revocations}|challenge={challenge}|checkpoint_sha256={cp}|receipt_a_sha256={a}|receipt_b_sha256={b}|previous={previous}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return prev+(row+'|sha256='+sha(row.encode())+'\n').encode()
    history1=append365(genesis365,1,1,'1'*64,'2'*64,'3'*64,'4'*64)
    history2=append365(history1,2,2,'5'*64,'6'*64,'7'*64,'8'*64)
    def capture_history(name,contents):
        witness_history.write_bytes(contents)
        data=call(rust365,'capture',witness_history).splitlines(keepends=True)
        assert len(data)==3
        cp=d/(name+'.checkpoint365')
        cp.write_text(''.join(data[:2]))
        assert data[2].strip()=='OUTSIDE_SHA256|'+sha(cp.read_bytes())
        return cp,sha(cp.read_bytes())
    cp1,pin1=capture_history('first',history1)
    cp2,pin2=capture_history('second',history2)
    def sign(name,private,pin,challenge,sessions,historypin):
        contents=f'SAPPHON366FINALITY|1|signer={pin}|challenge={challenge}|sessions={sessions}|revocations={sessions}|anchor365_sha256={historypin}|root={root}|enrollment_sha256={enroll}|witness_a={wa}|witness_b={wb}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(name+'.receipt');sig=d/(name+'.sig')
        doc.write_text(contents)
        call('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    nonce1='e'*64;nonce2='f'*64
    a1,sa1=sign('a1',private_a,signer_a,nonce1,1,pin1)
    b1,sb1=sign('b1',private_b,signer_b,nonce1,1,pin1)
    a2,sa2=sign('a2',private_a,signer_a,nonce2,2,pin2)
    b2,sb2=sign('b2',private_b,signer_b,nonce2,2,pin2)
    registry=d/'history367'
    identity=[registry,root,enroll,wa,wb,signer_a,signer_b]
    assert 'INITIALIZED' in call(binary,'init',*identity)
    def record(nonce,cp,pin,count,ra,sa,rb,sb,puba=public_a,pubb=public_b,ok=True):
        return call(binary,'record',*identity,rust366,rust365,witness_history,cp,pin,nonce,str(count),ra,sa,puba,rb,sb,pubb,ok=ok)
    witness_history.write_bytes(history1)
    assert 'sequence=1|sessions=1' in record(nonce1,cp1,pin1,1,a1,sa1,b1,sb1)
    original1=registry.read_bytes()
    record(nonce1,cp1,pin1,1,a1,sa1,b1,sb1,ok=False)
    assert registry.read_bytes()==original1
    checkpoint=d/'checkpoint367'
    capture=call(binary,'capture',registry).splitlines(keepends=True)
    assert len(capture)==3
    checkpoint.write_text(''.join(capture[:2]))
    fixed=sha(checkpoint.read_bytes())
    assert 'pinned_records=1|current_records=1' in call(binary,'compare',registry,checkpoint,fixed,signer_a,signer_b)
    witness_history.write_bytes(history2)
    assert 'sequence=2|sessions=2' in record(nonce2,cp2,pin2,2,a2,sa2,b2,sb2)
    original2=registry.read_bytes()
    assert 'pinned_records=1|current_records=2' in call(binary,'compare',registry,checkpoint,fixed,signer_a,signer_b)
    record(nonce2,cp2,pin2,2,a2,sa2,b2,sb2,ok=False)
    # Correctly signed stale highwater does not advance history.
    newnonce='9'*64
    stale_a,stale_sa=sign('stale_a',private_a,signer_a,newnonce,1,pin1)
    stale_b,stale_sb=sign('stale_b',private_b,signer_b,newnonce,1,pin1)
    witness_history.write_bytes(history1)
    record(newnonce,cp1,pin1,1,stale_a,stale_sa,stale_b,stale_sb,ok=False)
    witness_history.write_bytes(history2)
    # Two different signed checkpoint claims for the same challenge cannot be admitted.
    conflict,csig=sign('conflict',private_b,signer_b,'0'*64,2,'a'*64)
    proper,psig=sign('proper',private_a,signer_a,'0'*64,2,pin2)
    record('0'*64,cp2,pin2,2,proper,psig,conflict,csig,ok=False)
    record('0'*64,cp2,pin2,2,proper,psig,b2,sb2,pubb=impostor_pub,ok=False)
    assert registry.read_bytes()==original2
    # A full local rollback or cryptographically coherent fork cannot satisfy old fixed checkpoint.
    registry.write_bytes(original1.splitlines(keepends=True)[0])
    call(binary,'compare',registry,checkpoint,fixed,signer_a,signer_b,ok=False)
    header=original1.decode().splitlines(keepends=True)[0]
    row=original1.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    rewritten=row.replace('challenge='+nonce1,'challenge='+'8'*64)
    registry.write_bytes((header+rewritten+'|sha256='+sha(rewritten.encode())+'\n').encode())
    assert 'records=1' in call(binary,'audit',*identity)
    call(binary,'compare',registry,checkpoint,fixed,signer_a,signer_b,ok=False)
    # Coordinated replacement of local chain and expected outside pin remains possible.
    repinned=call(binary,'capture',registry).splitlines(keepends=True)
    checkpoint.write_text(''.join(repinned[:2]))
    assert 'CALLER_SUPPLIED_UNVERIFIED' in call(binary,'compare',registry,checkpoint,sha(checkpoint.read_bytes()),signer_a,signer_b)
    registry.write_bytes(original2);checkpoint.write_text(''.join(capture[:2]))
    call(binary,'compare',registry,checkpoint,'0'*64,signer_a,signer_b,ok=False)
    call(binary,'compare',registry,checkpoint,fixed,signer_b,signer_a,ok=False)
    registry.write_bytes(original2[:-1]);call(binary,'audit',*identity,ok=False)
    registry.write_bytes(original2)
    lock=pathlib.Path(str(registry)+'.lock');lock.write_text('busy')
    call(binary,'audit',*identity,ok=False);lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-367","verified_ed25519_finality_sessions":2,"replay":"REJECTED","stale_highwater":"REJECTED","signed_conflict":"REJECTED","fixed_pin_rollback":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON367 two native-verified Ed25519 finality sessions and pinned-history replay tests PASS; custody HOLD')
