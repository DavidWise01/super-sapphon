#!/usr/bin/env python3
"""SAPPHON-356: real Ed25519 pinned root, delegation and retrieval; custody simulation only."""
import hashlib,pathlib,subprocess,sys,tempfile
exe,rust355,rust354,evidence=sys.argv[1:]
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args,ok=True):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    def key(label):
        private=d/(label+'.private.pem');pub=d/(label+'.public.pem')
        cmd('openssl','genpkey','-algorithm','Ed25519','-out',private)
        cmd('openssl','pkey','-in',private,'-pubout','-out',pub)
        return private,pub,sha(pub.read_bytes())
    rootpriv,rootpub,rootpin=key('root')
    priv,pub,pin=key('custodian')
    impostorpriv,impostorpub,impostorpin=key('impostor')
    freeze='a'*64;genesis='b'*64;authority='c'*64;witness='d'*64;enrollment='e'*64;challenge='f'*64
    header=f'SAPPHON353LOG|1|freeze_sha256={freeze}|genesis_custodian={genesis}|authority={authority}|witness={witness}|enrollment_sha256={enrollment}|custody=SOURCE_OWNED_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n'.encode()
    body=f'SAPPHON353|1|sequence=1|rotations=3|challenge={"1"*64}|anchor_sha256={"2"*64}|previous={sha(header)}|enrollment_sha256={enrollment}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw'
    one=header+(body+'|sha256='+sha(body.encode())+'\n').encode()
    log=d/'continuity353';log.write_bytes(one)
    capture=cmd(rust354,'capture',log).splitlines(keepends=True)
    assert len(capture)==3
    anchor=d/'anchor354';anchor.write_text(''.join(capture[:2]))
    anchordigest=sha(anchor.read_bytes())
    def signed(name,body,private):
        doc=d/(name+'.txt');sig=d/(name+'.sig')
        doc.write_text(body)
        cmd('openssl','pkeyutl','-sign','-inkey',private,'-rawin','-in',doc,'-out',sig)
        return doc,sig
    delivered=f'SAPPHON355DELIVERY|1|custodian={pin}|challenge={challenge}|sessions=1|anchor_sha256={anchordigest}|enrollment_sha256={enrollment}|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    delivery,deliverysig=signed('delivery355',delivered,priv)
    delegated=f'SAPPHON356DELEGATE|1|root={rootpin}|custodian={pin}|challenge={challenge}|minimum_sessions=1|enrollment_sha256={enrollment}|root_authority=CALLER_PINNED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    delegation,delegationsig=signed('delegation356',delegated,rootpriv)
    retrieved=f'SAPPHON356RETRIEVE|1|custodian={pin}|challenge={challenge}|sessions=1|delivery_sha256={sha(delivery.read_bytes())}|anchor_sha256={anchordigest}|delegation_sha256={sha(delegation.read_bytes())}|enrollment_sha256={enrollment}|channel=FILE_FIXTURE_UNVERIFIED|custody=INDEPENDENCE_UNVERIFIED|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|recovery_authorized=false|decision=HOLD|watermark=.dlw\n'
    retrieval,retrievalsig=signed('retrieval356',retrieved,priv)
    args=[log,anchor,delivery,deliverysig,pub,pin,challenge,'1',enrollment,rust354,rust355,delegation,delegationsig,rootpub,rootpin,retrieval,retrievalsig,sha(retrieval.read_bytes())]
    assert 'PINNED_ROOT_SIGNED_RETRIEVAL_HOLD' in cmd(exe,'verify',*args)
    def fail(idx,value):
        changed=args.copy();changed[idx]=value
        cmd(exe,'verify',*changed,ok=False)
    fail(14,impostorpin)
    fail(13,impostorpub)
    fail(5,impostorpin)
    fail(6,'0'*64)
    fail(7,'2')
    fail(8,'0'*64)
    fail(17,'0'*64)
    fail(15,d/'missing-retrieval')
    fail(11,d/'missing-delegation')
    fail(10,d/'missing-native355')
    stale,stalesig=signed('stale356',retrieved.replace('sessions=1','sessions=0'),priv)
    fail(15,stale);fail(16,stalesig)
    # Signed equivocation using the same key, but a conflicting historical digest, is rejected.
    equiv,equivsig=signed('equiv356',retrieved.replace(f'anchor_sha256={anchordigest}',f'anchor_sha256={"9"*64}'),priv)
    changed=args.copy();changed[15]=equiv;changed[16]=equivsig;changed[17]=sha(equiv.read_bytes())
    cmd(exe,'verify',*changed,ok=False)
    # A globally substituted, caller-pinned root may still invent an alternate local world.
    # No test claims to prove that an outside organization holds the original key.
    log.write_bytes(header)
    cmd(exe,'verify',*args,ok=False)
    pathlib.Path(evidence).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(evidence).write_text('{"phase":"SAPPHON-356","native_signed_delivery_chain":"PASS","root_delegation_ed25519":"PASS","missing_stale_substituted":"REJECTED","outside_custody":"UNVERIFIED","decision":"HOLD"}\n')
print('SAPPHON-356 ROOT-DELEGATED SIGNED RETRIEVAL PASS; INDEPENDENT CUSTODY HOLD')
