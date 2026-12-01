#!/usr/bin/env python3
"""SAPPHON-371: two Ed25519-qualified historical epochs; rollback, replay and repin."""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust370,rust369,evidence=sys.argv[1:]
def sha(data):return hashlib.sha256(data).hexdigest()
def run(*args,ok=True):
    p=subprocess.run([str(v) for v in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp)
    def key(label):
        private=d/(label+'.priv.pem');pub=d/(label+'.pub.pem')
        run('openssl','genpkey','-algorithm','Ed25519','-out',private)
        run('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    ak,ap,a=key('custodian_a')
    bk,bp,b=key('custodian_b')
    ik,ip,impostor=key('impostor')
    root='a'*64;enroll='b'*64;signer_a='c'*64;signer_b='d'*64;authority='e'*64
    history=d/'registry369'
    run(rust369,'init',history,root,enroll,signer_a,signer_b,a,b,authority)
    genesis=history.read_bytes()
    def add(previous,index,records,nonce,checkpoint,edoc,ra,rb):
        prior=sha(previous) if index==1 else previous.decode().splitlines()[-1].rsplit('|sha256=',1)[-1]
        row=f'SAPPHON369|1|sequence={index}|records={records}|challenge={nonce}|checkpoint367_sha256={checkpoint}|enrollment368_sha256={edoc}|ack_a_sha256={ra}|ack_b_sha256={rb}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return previous+(row+'|sha256='+sha(row.encode())+'\n').encode()
    first=add(genesis,1,1,'1'*64,'2'*64,'3'*64,'4'*64,'5'*64)
    second=add(first,2,2,'6'*64,'7'*64,'8'*64,'9'*64,'0'*64)
    def checkpoint(name,history_bytes):
        history.write_bytes(history_bytes)
        items=run(rust369,'capture',history).splitlines(keepends=True)
        assert len(items)==3
        doc=d/(name+'.anchor369');doc.write_text(''.join(items[:2]))
        pin=sha(doc.read_bytes())
        assert items[2].strip()=='OUTSIDE_SHA256|'+pin
        return doc,pin
    checkpoint1,pin1=checkpoint('first',first)
    checkpoint2,pin2=checkpoint('second',second)
    def signed(label,private,who,nonce,count,pin,origroot=root):
        text=f'SAPPHON370FINALITY|1|custodian={who}|challenge={nonce}|epochs={count}|anchor369_sha256={pin}|root={origroot}|enrollment367={enroll}|custodian_a={a}|custodian_b={b}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        doc=d/(label+'.txt');sig=d/(label+'.sig')
        doc.write_text(text)
        run('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    challenge1='f'*64;challenge2='e'*64
    a1,siga1=signed('a1',ak,a,challenge1,1,pin1)
    b1,sigb1=signed('b1',bk,b,challenge1,1,pin1)
    a2,siga2=signed('a2',ak,a,challenge2,2,pin2)
    b2,sigb2=signed('b2',bk,b,challenge2,2,pin2)
    ledger=d/'finality371'
    identity=[ledger,root,enroll,a,b]
    assert 'INITIALIZED' in run(binary,'init',*identity)
    def append(nonce,epochs,cp,pin,ca,siga,cb,sigb,puba=ap,pubb=bp,ok=True):
        return run(binary,'record',*identity,rust370,rust369,history,cp,pin,nonce,str(epochs),ca,siga,puba,cb,sigb,pubb,ok=ok)
    history.write_bytes(first)
    assert 'records=1|epochs=1' in append(challenge1,1,checkpoint1,pin1,a1,siga1,b1,sigb1)
    old=ledger.read_bytes()
    append(challenge1,1,checkpoint1,pin1,a1,siga1,b1,sigb1,ok=False)
    assert ledger.read_bytes()==old
    frozen=d/'original371'
    pieces=run(binary,'capture',ledger).splitlines(keepends=True)
    assert len(pieces)==3
    frozen.write_text(''.join(pieces[:2]))
    frozen_pin=sha(frozen.read_bytes())
    assert pieces[2].strip()=='OUTSIDE_SHA256|'+frozen_pin
    assert 'pinned_records=1|current_records=1' in run(binary,'compare',ledger,frozen,frozen_pin,a,b)
    history.write_bytes(second)
    assert 'records=2|epochs=2' in append(challenge2,2,checkpoint2,pin2,a2,siga2,b2,sigb2)
    final=ledger.read_bytes()
    assert 'pinned_records=1|current_records=2' in run(binary,'compare',ledger,frozen,frozen_pin,a,b)
    append(challenge2,2,checkpoint2,pin2,a2,siga2,b2,sigb2,ok=False)
    # Even correctly signed stale historical claims cannot advance a retained highwater.
    stale_nonce='7'*64
    stale_a,stale_sa=signed('stale_a',ak,a,stale_nonce,1,pin1)
    stale_b,stale_sb=signed('stale_b',bk,b,stale_nonce,1,pin1)
    history.write_bytes(first)
    append(stale_nonce,1,checkpoint1,pin1,stale_a,stale_sa,stale_b,stale_sb,ok=False)
    history.write_bytes(second)
    # Signed equivocation and a substituted public key must fail.
    equiv_a,equiv_asig=signed('equiv_a',ak,a,'8'*64,2,pin2)
    equiv_b,equiv_bsig=signed('equiv_b',bk,b,'8'*64,2,'9'*64)
    append('8'*64,2,checkpoint2,pin2,equiv_a,equiv_asig,equiv_b,equiv_bsig,ok=False)
    append('8'*64,2,checkpoint2,pin2,equiv_a,equiv_asig,b2,sigb2,pubb=ip,ok=False)
    assert ledger.read_bytes()==final
    # Locally valid full rollback and coherent rehashed fork reject unchanged outside checkpoint.
    ledger.write_bytes(old.splitlines(keepends=True)[0])
    run(binary,'compare',ledger,frozen,frozen_pin,a,b,ok=False)
    header=old.decode().splitlines(keepends=True)[0]
    body=old.decode().splitlines()[1].rsplit('|sha256=',1)[0]
    changed=body.replace('challenge='+challenge1,'challenge='+'0'*64)
    ledger.write_bytes((header+changed+'|sha256='+sha(changed.encode())+'\n').encode())
    assert 'records=1' in run(binary,'audit',*identity)
    run(binary,'compare',ledger,frozen,frozen_pin,a,b,ok=False)
    # If an attacker controls BOTH local registry and expected outside pin, rewrite is undetectable.
    altered=run(binary,'capture',ledger).splitlines(keepends=True)
    frozen.write_text(''.join(altered[:2]))
    assert 'CALLER_SUPPLIED_UNVERIFIED' in run(binary,'compare',ledger,frozen,sha(frozen.read_bytes()),a,b)
    ledger.write_bytes(final);frozen.write_text(''.join(pieces[:2]))
    run(binary,'compare',ledger,frozen,'0'*64,a,b,ok=False)
    run(binary,'compare',ledger,frozen,frozen_pin,b,a,ok=False)
    ledger.write_bytes(final[:-1]);run(binary,'audit',*identity,ok=False)
    ledger.write_bytes(final)
    lock=pathlib.Path(str(ledger)+'.lock');lock.write_text('busy')
    run(binary,'audit',*identity,ok=False);lock.unlink()
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-371","authenticated_epochs":2,"ed25519_custodians":2,"replay":"REJECTED","stale_highwater":"REJECTED","signed_equivocation":"REJECTED","rollback":"REJECTED","fork":"REJECTED","coordinated_repin":"NOT_PREVENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON371 two signed finality epochs, replay and original-pinned highwater PASS; independent custody HOLD')
