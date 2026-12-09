"""SAPPHON-643: verify a byte-exact, signed 641 publication bundle.

This module verifies the complete *simulated* 638-641 ancestry after the
bundle is retrieved. Transport origin is verified by fetch_hosted643.py.
A signed GitHub Actions artifact is NOT independent custody or GitHub Pages.
"""
import base64
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dual_highwater614 import H, Hold, raw
from checkpoint619 import GENESIS
from signed_publication641 import verify_publication
from external_highwater639 import verify_highwater
from witness_succession638 import verify_succession

FILES=("publication.json","pair.json","witness_a.json","witness_b.json",
       "succession.json","manifest.json")
DATA_FILES=FILES[:-1]

def parse_canonical(data,label):
    if not isinstance(data,bytes):raise Hold(label+" bytes required")
    try:value=json.loads(data)
    except (ValueError,TypeError) as exc:raise Hold(label+" malformed") from exc
    if raw(value)!=data:raise Hold(label+" bytes not canonical")
    return value

def public_key(data):
    try:
        b=base64.b64decode(data,validate=True)
        if len(b)!=32:raise ValueError("invalid public length")
        return Ed25519PublicKey.from_public_bytes(b)
    except Exception as exc:raise Hold("untrusted public key bytes") from exc

def verify_bundle(data,expected_publication_digest,expected_run_id,
                  expected_sha,expected_repo="DavidWise01/super-sapphon"):
    if not isinstance(data,dict) or set(data)!=set(FILES):
        raise Hold("missing exact hosted artifact member")
    objects={name:parse_canonical(data[name],name) for name in FILES}
    m=objects["manifest.json"]
    keys={"protocol","identity","repository","run_id","head_sha",
          "publisher_key","witness_a_key","witness_b_key",
          "succession_signer_key","succession_challenger_key",
          "sha256"}
    if not isinstance(m,dict) or set(m)!=keys or m["protocol"]!="SAPPHON-643-hosted-readback-v1":
        raise Hold("hosted source manifest invalid")
    if m["repository"]!=expected_repo or m["run_id"]!=str(expected_run_id) or m["head_sha"]!=expected_sha:
        raise Hold("hosted source identity mismatch")
    if not isinstance(m["sha256"],dict) or set(m["sha256"])!=set(DATA_FILES):
        raise Hold("hosted source digest inventory invalid")
    for name in DATA_FILES:
        if H(data[name])!=m["sha256"][name]:
            raise Hold("hosted source bytes digest mismatch")
    pub=public_key(m["publisher_key"])
    akey=public_key(m["witness_a_key"])
    bkey=public_key(m["witness_b_key"])
    signer=public_key(m["succession_signer_key"])
    challenger=public_key(m["succession_challenger_key"])
    p=objects["publication.json"]
    pair=objects["pair.json"]
    a=objects["witness_a.json"]
    b=objects["witness_b.json"]
    succession=objects["succession.json"]
    pd=verify_publication(p,pub,m["identity"])
    if pd!=expected_publication_digest:
        raise Hold("expected signed publication digest mismatch")
    if not isinstance(pair,dict) or set(pair)!={"protocol","sequence","tip",
                 "previous_pair","a_digest","b_digest"}:
        raise Hold("exact pair fields invalid")
    if pair["protocol"]!="SAPPHON-640-dual-witness-v1" or pair["sequence"]!=1 or pair["previous_pair"]!=GENESIS:
        raise Hold("pair genesis ancestry mismatch")
    body=p["body"]
    if body["sequence"]!=1 or body["previous_publication"]!=GENESIS:
        raise Hold("publication genesis ancestry mismatch")
    if H(data["pair.json"])!=body["pair_digest"] or pair["tip"]!=body["pair_tip"]:
        raise Hold("publication references wrong original pair")
    da=verify_highwater(a,akey,m["identity"],signer)
    db=verify_highwater(b,bkey,m["identity"],signer)
    if da!=pair["a_digest"] or db!=pair["b_digest"] or da==db:
        raise Hold("dual witness signature/digest mismatch")
    st=verify_succession(succession,signer,challenger,m["identity"])
    if st!=pair["tip"] or a["body"]["succession_tip"]!=st or b["body"]["succession_tip"]!=st:
        raise Hold("competing succession ancestry")
    if a["body"]["sequence"]!=1 or b["body"]["sequence"]!=1:
        raise Hold("witness sequence mismatch")
    if a["body"]["previous_highwater"]!=GENESIS or b["body"]["previous_highwater"]!=GENESIS:
        raise Hold("witness historical predecessor mismatch")
    if a["body"]["succession_signer"]!=b["body"]["succession_signer"]:
        raise Hold("witness signer fork")
    if H(data["publication.json"])!=pd:
        raise Hold("publication exact byte mismatch")
    return {"status":"HOSTED_BYTES_CRYPTOGRAPHICALLY_VALID",
            "publication_digest":pd,"pair_digest":H(data["pair.json"]),
            "succession_tip":st,"source_run":m["run_id"],
            "independent_finality":"HOLD"}
