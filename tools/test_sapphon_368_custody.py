#!/usr/bin/env python3
"""SAPPHON-368 root-signed enrollment + two Ed25519 custody acknowledgments.
Source-owned fixtures explicitly test the coordinated re-pinning failure boundary.
"""
import hashlib,pathlib,subprocess,sys,tempfile
binary,rust367,evidence=sys.argv[1:]
def sha(data):return hashlib.sha256(data).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(name):
        private=d/(name+'.private.pem');public=d/(name+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',public)
        return private,public,sha(public.read_bytes())
    authority_private,authority_public,authority_pin=key('authority')
    a_private,a_public,a_pin=key('custodian_a')
    b_private,b_public,b_pin=key('custodian_b')
    fake_private,fake_public,fake_pin=key('impostor')
    root='a'*64;enroll367='b'*64;wa='c'*64;wb='d'*64
    signer_a='e'*64;signer_b='f'*64
    challenge='1'*64
    history=d/'registry367'
    cmd(rust367,'init',history,root,enroll367,wa,wb,signer_a,signer_b)
    genesis=history.read_bytes()
    def row(prev,seq,session,nonce,checkpoint):
        prior=sha(prev) if seq==1 else prev.decode().splitlines()[-1].rsplit('|sha256=',1)[1]
        body=f'SAPPHON367|1|sequence={seq}|sessions={session}|challenge={nonce}|checkpoint365_sha256={checkpoint}|receipt_a_sha256={"2"*64}|receipt_b_sha256={"3"*64}|previous={prior}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
        return prev+(body+'|sha256='+sha(body.encode())+'\n').encode()
    first=row(genesis,1,1,'4'*64,'5'*64)
    history.write_bytes(first)
    captures=cmd(rust367,'capture',history).splitlines(keepends=True)
    assert len(captures)==3
    cp=d/'checkpoint367'
    cp.write_text(''.join(captures[:2]))
    outside=sha(cp.read_bytes())
    assert captures[2].strip()==f'OUTSIDE_SHA256|{outside}'
    def signed(name,contents,private):
        doc=d/(name+'.txt');sig=d/(name+'.sig')
        doc.write_text(contents)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    def enroll_text(expectedpin=outside,custa=a_pin,custb=b_pin,nonce=challenge,minimum=1):
        return f'SAPPHON368ENROLL|1|root={root}|enrollment367={enroll367}|signer_a={signer_a}|signer_b={signer_b}|custodian_a={custa}|custodian_b={custb}|challenge={nonce}|checkpoint367_sha256={expectedpin}|minimum_records={minimum}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    edoc,esig=signed('enrollment368',enroll_text(),authority_private)
    frozen=sha(edoc.read_bytes())
    def acknowledgment(name,private,pin,cp_pin=outside,enrollment_pin=frozen,nonce=challenge,records=1):
        contents=f'SAPPHON368CUSTODY|1|custodian={pin}|challenge={nonce}|records={records}|checkpoint367_sha256={cp_pin}|enrollment368_sha256={enrollment_pin}|root={root}|channel=LOCAL_FILE_FIXTURE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
        return signed(name,contents,private)
    da,sa=acknowledgment('a',a_private,a_pin)
    db,sb=acknowledgment('b',b_private,b_pin)
    args=[history,cp,outside,root,enroll367,signer_a,signer_b,rust367,challenge,'1',edoc,esig,authority_public,authority_pin,frozen,da,sa,a_public,a_pin,db,sb,b_public,b_pin]
    def verify(a=args,ok=True):return cmd(binary,'verify',*a,ok=ok)
    assert 'ROOT_ENROLLED_TWO_SIGNED_CUSTODY_ACKS_HOLD' in verify()
    assert 'retrieval=LOCAL_FILE_ONLY' in verify()
    def reject(index,value):
        changed=args.copy();changed[index]=value;verify(changed,False)
    reject(2,'0'*64) # original checkpoint hash
    reject(3,'0'*64) # original root
    reject(4,'0'*64) # original enrollment
    reject(5,signer_b) # original signer
    reject(8,'0'*64) # session challenge
    reject(9,'2') # stale source-owned highwater
    reject(13,fake_pin) # changed root enrollment authority key pin
    reject(14,'0'*64) # replaced frozen enrollment digest
    reject(17,fake_public) # substitute A key
    reject(18,fake_pin) # pin mismatch
    reject(22,fake_public)
    reject(19,d/'missing-custody-b')
    reject(10,d/'missing-enrollment')
    reject(16,d/'missing-signature-a')
    changed=args.copy();changed[19]=da;changed[20]=sa;changed[21]=a_public;changed[22]=a_pin;verify(changed,False)
    # Contradictory claim genuinely signed by B must still fail.
    conflict,conflictsig=acknowledgment('conflict',b_private,b_pin,cp_pin='7'*64)
    changed=args.copy();changed[19]=conflict;changed[20]=conflictsig;verify(changed,False)
    # Historical rollback and a coherent rewrite are refused against original checkpoint.
    history.write_bytes(genesis);verify(ok=False)
    changed_row=first.decode().splitlines()[1].rsplit('|sha256=',1)[0].replace('challenge='+'4'*64,'challenge='+'8'*64)
    fork=genesis+(changed_row+'|sha256='+sha(changed_row.encode())+'\n').encode()
    history.write_bytes(fork)
    assert 'records=1' in cmd(rust367,'audit',history,root,enroll367,wa,wb,signer_a,signer_b)
    verify(ok=False)
    # Same controller can replace ALL history, anchor, enrollment signatures and pins.
    alternative=cmd(rust367,'capture',history).splitlines(keepends=True)
    cp.write_text(''.join(alternative[:2]))
    newoutside=sha(cp.read_bytes())
    newedoc,newesig=signed('repin_enrollment',enroll_text(expectedpin=newoutside),authority_private)
    newfrozen=sha(newedoc.read_bytes())
    newa,newsa=acknowledgment('repin_a',a_private,a_pin,newoutside,newfrozen)
    newb,newsb=acknowledgment('repin_b',b_private,b_pin,newoutside,newfrozen)
    substitute=args.copy()
    substitute[2]=newoutside
    substitute[10]=newedoc;substitute[11]=newesig;substitute[14]=newfrozen
    substitute[15]=newa;substitute[16]=newsa;substitute[19]=newb;substitute[20]=newsb
    assert 'LOCAL_FILE_ONLY' in verify(substitute)
    # A test-provided root-owned enrollment signature does not establish actual outside custody.
    history.write_bytes(first);cp.write_text(''.join(captures[:2]))
    edoc.write_text(edoc.read_text().replace('minimum_records=1','minimum_records=2'))
    verify(ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-368","root_signed_enrollment":"PASS","two_ed25519_custodian_acknowledgments":"PASS","fixed_pin_rollback":"REJECTED","contradictory_custody_claim":"REJECTED","coordinated_repin":"NOT_PREVENTED","remote_retrieval":"NOT_IMPLEMENTED","independent_witnesses":0,"decision":"HOLD"}\n')
print('SAPPHON368 root enrollment, two custody Ed25519 receipts and frozen highwater PASS; independent custody HOLD')
