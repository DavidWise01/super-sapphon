#!/usr/bin/env python3
"""SAPPHON-277: native immutable receipts, mock Ed25519 attestation and conflict HOLD.

Cryptographically valid signatures originate within this source-owned suite.
There is no real independent enrollment, third-party bytes or external anchor.
"""
import base64,copy,hashlib,json,pathlib,shutil,subprocess,sys,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
if len(sys.argv)<4:raise SystemExit("USAGE: suite binary277 binary276 binary275 [evidence.json]")
BIN277=pathlib.Path(sys.argv[1]).resolve()
BIN276=pathlib.Path(sys.argv[2]).resolve()
BIN275=pathlib.Path(sys.argv[3]).resolve()
events=[]
def run(binary,op,root,*args,success=True,diagnostic=None):
    argv=[str(binary),op,str(root)]
    if binary==BIN277 and op!="inspect":
        argv.extend((str(BIN276),str(BIN275)))
    elif binary==BIN276:
        argv.append(str(BIN275))
    argv.extend(map(str,args))
    p=subprocess.run(argv,capture_output=True,text=True,timeout=25)
    output=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError((op,"EXIT",p.returncode,output))
    if diagnostic and diagnostic not in output:raise AssertionError((op,"DIAGNOSTIC",diagnostic,output))
    events.append({"op":op,"exit":p.returncode,"message":output[:350]})
def signed(receipt_path,key,source_alias):
    receipt=receipt_path.read_bytes()
    public=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    return {"receipt_sha256":hashlib.sha256(receipt).hexdigest(),
      "full_receipt_utf8":receipt.decode(),
      "source_owned_alias":source_alias,
      "claimed_external_control":True,
      "public_key_pem":public,
      "key_pin_sha256":hashlib.sha256(public.encode()).hexdigest(),
      "signature_base64":base64.b64encode(key.sign(receipt)).decode()}
def verify(claim,actual):
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        if hashlib.sha256(actual).hexdigest()!=claim["receipt_sha256"]:return False
        if claim["full_receipt_utf8"].encode()!=actual:return False
        pem=claim["public_key_pem"]
        if hashlib.sha256(pem.encode()).hexdigest()!=claim["key_pin_sha256"]:return False
        key=load_pem_public_key(pem.encode())
        key.verify(base64.b64decode(claim["signature_base64"],validate=True),actual)
        return True
    except Exception:return False
with tempfile.TemporaryDirectory(prefix="sapphon277-") as tmp:
    root=pathlib.Path(tmp);state=root/"live";receipts=root/"receipts"
    run(BIN275,"init",state,"0"*64,diagnostic="INIT_COUNTER_0_HOLD")
    run(BIN276,"seal",state,diagnostic="CHECKPOINT_0_SEALED_HOLD")
    run(BIN275,"advance",state,"1"*64,diagnostic="ADVANCE_DURABLE_HOLD")
    run(BIN276,"seal-next",state,diagnostic="CHECKPOINT_1_SEALED_HOLD")
    snap1=root/"snapshot1";shutil.copytree(state,snap1)
    first=receipts/"generation1.anchor"
    run(BIN277,"export",state,first,diagnostic="SOURCE_OWNED_IMMUTABLE_RECEIPT_EXPORTED_HOLD")
    run(BIN277,"inspect",first,diagnostic="RECEIPT_PARSE_VALID_GENERATION_1")
    run(BIN277,"compare",state,first,diagnostic="SOURCE_OWNED_RECEIPT_MATCH_NOT_INDEPENDENT_HOLD")
    run(BIN277,"export",state,first,success=False,diagnostic="IMMUTABLE_RECEIPT_ALREADY_EXISTS")
    run(BIN275,"advance",state,"2"*64,diagnostic="ADVANCE_DURABLE_HOLD")
    run(BIN276,"seal-next",state,diagnostic="CHECKPOINT_2_SEALED_HOLD")
    second=receipts/"generation2.anchor"
    run(BIN277,"export",state,second,diagnostic="SOURCE_OWNED_IMMUTABLE_RECEIPT_EXPORTED_HOLD")
    run(BIN277,"compare",state,second,diagnostic="SOURCE_OWNED_RECEIPT_MATCH_NOT_INDEPENDENT_HOLD")
    # Prior source-owned receipt cannot be substituted for the current head.
    run(BIN277,"compare",state,first,success=False,diagnostic="RECEIPT_COUNTER_CONFLICT")
    run(BIN277,"compare",snap1,second,success=False,diagnostic="RECEIPT_COUNTER_CONFLICT")
    # Native exact-content readout survives independent process invocation.
    copied=receipts/"detached-copy.anchor"
    shutil.copyfile(second,copied)
    run(BIN277,"inspect",copied,diagnostic="RECEIPT_PARSE_VALID_GENERATION_2")
    run(BIN277,"compare",state,copied,diagnostic="SOURCE_OWNED_RECEIPT_MATCH_NOT_INDEPENDENT_HOLD")
    malformed=receipts/"truncated.anchor";malformed.write_bytes(second.read_bytes()[:-1])
    run(BIN277,"inspect",malformed,success=False,diagnostic="TRUNCATED_RECEIPT")
    altered=receipts/"altered.anchor"
    changed=second.read_text().replace("|2|2|","|2|1|")
    altered.write_text(changed)
    run(BIN277,"compare",state,altered,success=False,diagnostic="RECEIPT_GENERATION_CONFLICT")
    # Three distinct owner-controlled signers. Two sign current receipt,
    # one signs older state; all signatures remain cryptographically valid.
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    claims=[signed(second,keys[0],"source-owned-A"),
            signed(second,keys[1],"source-owned-B"),
            signed(first,keys[2],"source-owned-C-stale")]
    assert all(verify(claim,claim["full_receipt_utf8"].encode()) for claim in claims)
    assert not verify(claims[2],second.read_bytes())
    assert len({x["key_pin_sha256"] for x in claims})==3
    # Repeated signing receipt is replay, not a fresh independent custodian.
    duplicate=copy.deepcopy(claims[0])
    all_claims=claims+[duplicate]
    seen=set();duplicates=[]
    for i,x in enumerate(all_claims):
        fingerprint=(x["receipt_sha256"],x["key_pin_sha256"],x["signature_base64"])
        if fingerprint in seen:duplicates.append(i)
        seen.add(fingerprint)
    assert duplicates==[3]
    forged=copy.deepcopy(claims[0]);forged["signature_base64"]="bad"
    assert not verify(forged,second.read_bytes())
    substituted=copy.deepcopy(claims[0]);substituted["receipt_sha256"]="f"*64
    assert not verify(substituted,second.read_bytes())
    key_swap=copy.deepcopy(claims[0]);key_swap["public_key_pem"]=claims[1]["public_key_pem"]
    assert not verify(key_swap,second.read_bytes())
    # Both contemporaneous and stale highwater signatures are retained;
    # no winner, receipt deletion, external provenance, or recovery.
    results={"schema":"sapphon-277-content-addressed-source-owned-receipt-v1",
       "native_separate_process_operations":events,
       "all_source_owned_signed_receipts":all_claims,
       "source_owned_signature_valid_count":3,
       "duplicate_signed_claim_indices":duplicates,
       "stale_signed_checkpoint_receipt_sha256":claims[2]["receipt_sha256"],
       "latest_signed_checkpoint_receipt_sha256":claims[0]["receipt_sha256"],
       "conflicting_highwater_claim_retained":True,
       "old_receipt_replay_rejected_against_new_checkpoint":True,
       "receipt_path_overwrite_rejected":True,
       "truncated_receipt_rejected":True,
       "forged_receipt_signature_rejected":True,
       "substituted_receipt_digest_rejected":True,
       "source_owned_signer_collision_and_replay_detected":True,
       "external_witness_enrollment_authenticated":False,
       "independently_authenticated_witnesses":0,
       "independent_admission":"DENY",
       "reconciliation":"NO_WINNER_SELECTED",
       "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>4:
        output=pathlib.Path(sys.argv[4]);output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(results,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_277_NATIVE_RECEIPT_EXPORT_SIGNED_REPLAY_CONFLICT_THREE_SOURCE_KEYS_ZERO_INDEPENDENT_HOLD",len(events))
