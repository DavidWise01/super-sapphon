#!/usr/bin/env python3
"""SAPPHON-278: detached native Rust readback and source-owned key-rotation tests.

Each native command executes in a new OS process. Mock custodians and signing
keys are source-owned; no external enrollment or third-party retention exists.
"""
import base64,copy,hashlib,json,pathlib,shutil,subprocess,sys,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_pem_public_key
if len(sys.argv)<5:raise SystemExit("USAGE: suite binary278 binary277 binary276 binary275 [evidence.json]")
BINS=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
b278,b277,b276,b275=BINS
results=[]
def invoke(binary,*arguments,success=True,expected=None):
    p=subprocess.run([str(binary),*map(str,arguments)],capture_output=True,text=True,timeout=25)
    txt=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError(("EXIT",binary.name,arguments,p.returncode,txt))
    if expected is not None and expected not in txt:raise AssertionError(("DIAGNOSTIC",expected,txt))
    results.append({"binary":binary.name,"operation":str(arguments[0]),"exit":p.returncode,"diagnostic":txt[:250]})
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def claim(path,key,identity,root="DavidWise01/super-sapphon"):
    data=path.read_bytes()
    pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    return {"claimed_custodian":identity,"claimed_owner_root":root,
        "claimed_independent":True,
        "receipt_sha256":hashlib.sha256(data).hexdigest(),
        "public_key_pem":pem,"pin_sha256":hashlib.sha256(pem.encode()).hexdigest(),
        "signature_base64":base64.b64encode(key.sign(data)).decode(),
        "receipt_bytes_utf8":data.decode()}
def check(c,data):
    try:
        pem=c["public_key_pem"]
        if hashlib.sha256(pem.encode()).hexdigest()!=c["pin_sha256"]:return False
        if hashlib.sha256(data).hexdigest()!=c["receipt_sha256"]:return False
        if c["receipt_bytes_utf8"].encode()!=data:return False
        load_pem_public_key(pem.encode()).verify(base64.b64decode(c["signature_base64"],validate=True),data)
        return True
    except Exception:return False
with tempfile.TemporaryDirectory(prefix="sapphon278-") as temp:
    root=pathlib.Path(temp);live=root/"state";archive=root/"archive"
    invoke(b275,"init",live,"0"*64,expected="INIT_COUNTER_0_HOLD")
    invoke(b276,"seal",live,b275,expected="CHECKPOINT_0_SEALED_HOLD")
    invoke(b275,"advance",live,"1"*64,expected="ADVANCE_DURABLE_HOLD")
    invoke(b276,"seal-next",live,b275,expected="CHECKPOINT_1_SEALED_HOLD")
    first=root/"receipt-1.anchor"
    invoke(b277,"export",live,b276,b275,first,expected="SOURCE_OWNED_IMMUTABLE_RECEIPT_EXPORTED_HOLD")
    invoke(b275,"advance",live,"2"*64,expected="ADVANCE_DURABLE_HOLD")
    invoke(b276,"seal-next",live,b275,expected="CHECKPOINT_2_SEALED_HOLD")
    second=root/"receipt-2.anchor"
    invoke(b277,"export",live,b276,b275,second,expected="SOURCE_OWNED_IMMUTABLE_RECEIPT_EXPORTED_HOLD")
    pin1=sha(first);pin2=sha(second)
    detached=archive/"custody-receipt.anchor"
    invoke(b278,"archive",second,pin2,detached,expected="DETACHED_SOURCE_OWNED_RECEIPT_ARCHIVED_HOLD")
    invoke(b278,"verify",detached,pin2,expected="DETACHED_RECEIPT_GENERATION_2_SOURCE_OWNED_HOLD")
    invoke(b278,"archive",second,pin2,detached,success=False,expected="DETACHED_ARCHIVE_ALREADY_EXISTS")
    invoke(b278,"compare",second,pin2,detached,pin2,expected="MATCHING_SOURCE_OWNED_RECEIPTS_NO_CUSTODY_AUTHORITY_HOLD")
    invoke(b278,"compare",first,pin1,second,pin2,success=False,expected="CONFLICTING_HIGHWATER_CLAIMS")
    invoke(b278,"verify",detached,pin1,success=False,expected="DETACHED_RECEIPT_SHA256_MISMATCH")
    missing=archive/"unavailable.anchor"
    invoke(b278,"verify",missing,pin2,success=False,expected="DETACHED_RECEIPT_MISSING")
    mutated=archive/"substituted.anchor"
    raw=bytearray(detached.read_bytes());raw[17]^=1;mutated.write_bytes(raw)
    invoke(b278,"verify",mutated,pin2,success=False,expected="DETACHED_RECEIPT_SHA256_MISMATCH")
    truncated=archive/"truncated.anchor";truncated.write_bytes(detached.read_bytes()[:-1])
    invoke(b278,"verify",truncated,sha(truncated),success=False,expected="RECEIPT_TRUNCATED")
    # Key rotation and independent-root claims are simulated under one operator.
    keys=[Ed25519PrivateKey.generate() for _ in range(3)]
    claims=[claim(second,keys[0],"mock-A"),
            claim(second,keys[1],"mock-A-rotated","UnverifiedExternalA"),
            claim(first,keys[2],"mock-B","UnverifiedExternalB")]
    assert all(check(c,c["receipt_bytes_utf8"].encode()) for c in claims)
    assert not check(claims[2],second.read_bytes())
    changed=copy.deepcopy(claims[0]);changed["public_key_pem"]=claims[1]["public_key_pem"]
    assert not check(changed,second.read_bytes())
    bad=copy.deepcopy(claims[1]);bad["signature_base64"]="bad"
    assert not check(bad,second.read_bytes())
    replay=copy.deepcopy(claims[0])
    all_claims=claims+[replay]
    fingerprints=set();replays=[]
    for i,c in enumerate(all_claims):
        key=(c["pin_sha256"],c["receipt_sha256"],c["signature_base64"])
        if key in fingerprints:replays.append(i)
        fingerprints.add(key)
    assert replays==[3]
    assert len({x["claimed_owner_root"] for x in claims})==3
    assert len({x["pin_sha256"] for x in claims})==3
    assert pin1!=pin2
    assert b"SAPPHON277" in detached.read_bytes()
    # Outside custody is not established by the detached folder in same runner.
    report={"schema":"sapphon-278-detached-custody-negative-control-v1",
      "native_process_calls":results,"full_signed_source_owned_claims":all_claims,
      "observed_signature_validity_count":3,
      "duplicate_signed_claim_indices":replays,
      "distinct_self_declared_owner_roots":3,
      "detached_receipt_sha256":pin2,"stale_receipt_sha256":pin1,
      "stale_highwater_claim_retained":True,
      "different_self_claimed_owners_are_independent":False,
      "external_enrollment_root_authenticated":False,
      "external_custodian_loss_detected":True,
      "separate_operator_external_retention_proven":False,
      "independently_authenticated_witnesses":0,
      "admission":"DENY","reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>5:
        output=pathlib.Path(sys.argv[5]);output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_278_DETACHED_NATIVE_VERIFICATION_KEY_ROTATION_REPLAY_CONFLICT_EXTERNAL_CUSTODY_UNVERIFIED_HOLD",len(results))
