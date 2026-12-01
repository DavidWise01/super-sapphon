#!/usr/bin/env python3
"""SAPPHON-365: real two-key checkpoint signatures, replay, rewrites, highwater pins."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust364,rust363,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        priv=d/(name+'.private.pem');pub=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',priv)
        cmd('openssl','pkey','-in',priv,'-pubout','-out',pub)
        return priv,pub,sha(pub.read_bytes())
    pa,ka,wa=key('witnessA')
    pb,kb,wb=key('witnessB')
    pi,ki,wi=key('impostor')
    root='a'*64;enroll='b'*64;cust_a='c'*64;cust_b='d'*64
    history363=d/'registry363'
    cmd(rust363,'init',history363,root,enroll,cust_a,cust_b)
    base=history363.read_bytes()
    def make363(prev,seq,victim,nonce,doc):
        if seq==1:
            prev_hash=sha(prev)
        else:
            prev_hash=prev.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
        row=f'SAPPHON363|1|sequence={seq}|custodian={victim}|challenge={nonce}|revocation_sha256={doc}|previous={prev_hash}|old_status=REVOKED|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return prev+(row+'|sha256='+sha(row.encode())+'\n').encode()
    first=make363(base,1,cust_a,'1'*64,'2'*64)
    second=make363(first,2,cust_b,'3'*64,'4'*64)
    def rootcp(label,state):
        history363.write_bytes(state)
        lines=cmd(rust363,'capture',history363).splitlines(keepends=True)
        assert len(lines)==3
        cp=d/(label+'.363anchor')
        cp.write_text(''.join(lines[:2]))
        assert lines[2].strip()=='OUTSIDE_SHA256|'+sha(cp.read_bytes())
        return cp,sha(cp.read_bytes())
    cp1,pin1=rootcp('first',first)
    cp2,pin2=rootcp('second',second)
    def receipt(label,private,identity,challenge,revs,pin):
        body=f'SAPPHON364WITNESS|1|signer={identity}|challenge={challenge}|revocations={revs}|checkpoint_sha256={pin}|root={root}|enrollment_sha256={enroll}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(label+'.receipt');sig=d/(label+'.sig')
        doc.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    nonce1='e'*64;nonce2='f'*64
    a1,siga1=receipt('a1',pa,wa,nonce1,1,pin1)
    b1,sigb1=receipt('b1',pb,wb,nonce1,1,pin1)
    a2,siga2=receipt('a2',pa,wa,nonce2,2,pin2)
    b2,sigb2=receipt('b2',pb,wb,nonce2,2,pin2)
    registry=d/'witnesses365'
    baseargs=[registry,root,enroll,wa,wb]
    assert 'INITIALIZED' in cmd(binary,'init',*baseargs)
    def record(nonce,cp,pin,revs,doca,siga,docb,sigb,puba=ka,pubb=kb,ok=True):
        return cmd(binary,'record',*baseargs,rust364,rust363,history363,cp,pin,nonce,str(revs),doca,siga,puba,docb,sigb,pubb,ok=ok)
    history363.write_bytes(first)
    assert 'sessions=1|revocations=1' in record(nonce1,cp1,pin1,1,a1,siga1,b1,sigb1)
    state1=registry.read_bytes()
    record(nonce1,cp1,pin1,1,a1,siga1,b1,sigb1,ok=False)
    assert registry.read_bytes()==state1
    cp365=d/'historical365'
    capture=cmd(binary,'capture',registry).splitlines(keepends=True)
    assert len(capture)==3
    cp365.write_text(''.join(capture[:2]))
    outside=sha(cp365.read_bytes())
    assert capture[2].strip()=='OUTSIDE_SHA256|'+outside
    assert 'pinned_sessions=1|current_sessions=1' in cmd(binary,'compare',registry,cp365,outside,wa,wb)
    history363.write_bytes(second)
    assert 'sessions=2|revocations=2' in record(nonce2,cp2,pin2,2,a2,siga2,b2,sigb2)
    state2=registry.read_bytes()
    assert 'pinned_sessions=1|current_sessions=2' in cmd(binary,'compare',registry,cp365,outside,wa,wb)
    record(nonce2,cp2,pin2,2,a2,siga2,b2,sigb2,ok=False)
    # Correctly signed claims can still carry stale highwater or contradictory claims.
    history363.write_bytes(first)
    stalea,stalesiga=receipt('staleA',pa,wa,'5'*64,1,pin1)
    staleb,stalesigb=receipt('staleB',pb,wb,'5'*64,1,pin1)
    record('5'*64,cp1,pin1,1,stalea,stalesiga,staleb,stalesigb,ok=False)
    history363.write_bytes(second)
    conf,confsig=receipt('conflict',pb,wb,'6'*64,2,'9'*64)
    good,goodsig=receipt('good',pa,wa,'6'*64,2,pin2)
    record('6'*64,cp2,pin2,2,good,goodsig,conf,confsig,ok=False)
    record('6'*64,cp2,pin2,2,good,goodsig,b2,sigb2,pubb=ki,ok=False)
    assert registry.read_bytes()==state2
    # A locally valid rollback or coherently rehashed fork contradicts original checkpoint.
    registry.write_bytes(state1.splitlines(keepends=True)[0])
    cmd(binary,'compare',registry,cp365,outside,wa,wb,ok=False)
    header=state1.decode().splitlines(keepends=True)[0]
    body=state1.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    rewritten=body.replace('challenge='+nonce1,'challenge='+'7'*64)
    registry.write_bytes((header+rewritten+'|sha256='+sha(rewritten.encode())+'\n').encode())
    assert 'sessions=1' in cmd(binary,'audit',*baseargs)
    cmd(binary,'compare',registry,cp365,outside,wa,wb,ok=False)
    # Source owner changing the expected outside pin can still create a consistent alternate world.
    alternate=cmd(binary,'capture',registry).splitlines(keepends=True)
    cp365.write_text(''.join(alternate[:2]))
    assert 'CALLER_SUPPLIED_UNVERIFIED' in cmd(binary,'compare',registry,cp365,sha(cp365.read_bytes()),wa,wb)
    registry.write_bytes(state2);cp365.write_text(''.join(capture[:2]))
    cmd(binary,'compare',registry,cp365,'0'*64,wa,wb,ok=False)
    cmd(binary,'compare',registry,cp365,outside,wb,wa,ok=False)
    registry.write_bytes(state2[:-1])
    cmd(binary,'audit',*baseargs,ok=False)
    registry.write_bytes(state2)
    lock=pathlib.Path(str(registry)+'.lock')
    lock.write_text('busy');cmd(binary,'audit',*baseargs,ok=False);lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-365","signed_historical_sessions":2,"replayed_challenges":"REJECTED","stale_highwater":"REJECTED","coherent_forks":"REJECTED","fixed_pin_rollback":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON-365 two native verified Ed25519 checkpoints, cumulative history and pinned-prefix tests PASS; independent custody HOLD')
