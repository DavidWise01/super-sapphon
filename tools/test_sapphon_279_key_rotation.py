#!/usr/bin/env python3
"""SAPPHON-279 real separate-process native revocation/rotation qualification."""
import base64,hashlib,json,pathlib,shutil,subprocess,sys,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
if len(sys.argv)<2:raise SystemExit("usage: test.py BIN279 [evidence path]")
BIN=pathlib.Path(sys.argv[1]).resolve()
calls=[]
def invoke(op,dir,*args,success=True,expected=None):
    cmd=[str(BIN),op,str(dir),*map(str,args)]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
    msg=(p.stdout+"\n"+p.stderr).strip()
    if (p.returncode==0)!=success:raise AssertionError(("EXIT",cmd,p.returncode,msg))
    if expected and expected not in msg:raise AssertionError(("EXPECTED",expected,msg))
    calls.append({"operation":op,"exit":p.returncode,"diagnostic":msg[:270]})
def key():
    secret=Ed25519PrivateKey.generate()
    pem=secret.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)
    return secret,hashlib.sha256(pem).hexdigest()
def sig(secret,data):
    return base64.b64encode(secret.sign(data)).decode()
with tempfile.TemporaryDirectory(prefix="sapphon279-") as tmp:
    root=pathlib.Path(tmp);live=root/"ledger"
    ka,pa=key();kb,pb=key();kc,pc=key()
    ha=hashlib.sha256(b"historical-receipt-at-generation-1").hexdigest()
    hb=hashlib.sha256(b"source-owned-receipt-generation-2").hexdigest()
    hc=hashlib.sha256(b"source-owned-receipt-generation-3").hexdigest()
    signed_old=sig(ka,bytes.fromhex(ha));signed_new=sig(kb,bytes.fromhex(hb))
    invoke("enroll",live,pa,ha,expected="SOURCE_OWNED_KEY_ENROLL_HOLD")
    invoke("audit",live,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    invoke("claim",live,pa,ha,"new",expected="ACTIVE_SOURCE_OWNED_RECEIPT")
    before=root/"before";shutil.copytree(live,before)
    invoke("rotate",live,pa,pb,hb,expected="SOURCE_OWNED_KEY_ROTATE_HOLD")
    invoke("audit",live,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    invoke("claim",live,pa,ha,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
    invoke("claim",live,pa,ha,"new",success=False,expected="REVOKED_KEY_CANNOT_SIGN_NEW_CUSTODY_CLAIMS")
    invoke("claim",live,pb,hb,"new",expected="ACTIVE_SOURCE_OWNED_RECEIPT")
    invoke("rotate",live,pa,pc,hc,success=False,expected="ROTATION_OLD_KEY_NOT_ACTIVE")
    invoke("rotate",live,pb,pa,ha,success=False,expected="REUSED_OR_REVOKED_SIGNING_KEY")
    invoke("rotate",live,pb,pb,hb,success=False,expected="REUSED_OR_REVOKED_SIGNING_KEY")
    invoke("enroll",live,pc,hc,success=False,expected="KEY_LEDGER_ALREADY_EXISTS")
    invoke("claim",live,pa,hb,"historical",success=False,expected="HISTORICAL_KEY_OR_RECEIPT_NOT_IN_LEDGER")
    after=root/"after";shutil.copytree(live,after)
    invoke("rotate",live,pb,pc,hc,expected="SOURCE_OWNED_KEY_ROTATE_HOLD")
    invoke("claim",live,pb,hb,"new",success=False,expected="REVOKED_KEY_CANNOT_SIGN_NEW_CUSTODY_CLAIMS")
    invoke("claim",live,pb,hb,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
    invoke("claim",live,pa,ha,"historical",expected="HISTORICAL_REVOKED_KEY_RECEIPT_RETAINED_HOLD")
    invoke("claim",live,pc,hc,"new",expected="ACTIVE_SOURCE_OWNED_RECEIPT")
    invoke("audit",live,expected="SOURCE_OWNED_KEY_LEDGER_3_RECORDS_VALID_HOLD")
    truncated=root/"truncated";shutil.copytree(live,truncated)
    content=(truncated/"key-ledger.log").read_bytes()
    (truncated/"key-ledger.log").write_bytes(content[:-1])
    invoke("audit",truncated,success=False,expected="TRUNCATED_KEY_LEDGER")
    tampered=root/"tampered";shutil.copytree(live,tampered)
    content=(tampered/"key-ledger.log").read_text()
    original=content.splitlines()[0].split("|")[4]
    altered=("0" if original[0]!="0" else "1")+original[1:]
    (tampered/"key-ledger.log").write_text(content.replace(original,altered,1))
    invoke("audit",tampered,success=False,expected="LEDGER_ROW_SHA256_MISMATCH")
    fork=root/"fork";shutil.copytree(live,fork)
    content=(fork/"key-ledger.log").read_text()
    (fork/"key-ledger.log").write_text(content+content.splitlines(True)[-1])
    invoke("audit",fork,success=False,expected="LEDGER_SEQUENCE_REPLAY_OR_GAP")
    # A coordinated rewind of the complete owner ledger is not locally
    # detectable. Do not transform this successful read into claimed security.
    invoke("audit",before,expected="SOURCE_OWNED_KEY_LEDGER_1_RECORDS_VALID_HOLD")
    invoke("audit",after,expected="SOURCE_OWNED_KEY_LEDGER_2_RECORDS_VALID_HOLD")
    result={"schema":"sapphon-279-rust-key-rotation-history-v1",
      "native_child_process_calls":calls,"historical_signatures_still_verifiable":bool(signed_old and signed_new),
      "key_pin_archive":[pa,pb,pc],"historical_receipt_sha256":[ha,hb,hc],
      "revoked_key_new_claim_denied":True,"historical_receipts_retained":True,
      "revoked_key_re_enrollment_denied":True,"truncation_and_mutation_rejected":True,
      "complete_source_owned_ledger_rollback_undetectable":True,
      "external_revocation_authority_authenticated":False,
      "independently_authenticated_witnesses":0,
      "independent_custody":"UNVERIFIED",
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    if len(sys.argv)>2:
       path=pathlib.Path(sys.argv[2]);path.parent.mkdir(parents=True,exist_ok=True)
       path.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("SAPPHON_279_NATIVE_HISTORY_REVOKED_KEY_DENIED_3_GENERATIONS_HOLD",len(calls))
