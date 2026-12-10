"""SAPPHON-681: separately retained signed recovery-highwater anchor.

This is a local stand-in for an out-of-band custodian. The verifier requires
the anchor's digest and signing public key from a trusted external input.
No independent external custody is claimed by this CI fixture.
"""
import base64,json,sqlite3,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from dual_highwater614 import H,Hold,raw,hex64,pub_bytes
from witness680 import verify as verify680

DOMAIN="SAPPHON-681-retained-recovery-anchor-v1"

def create_anchor(request,signer):
    expected={"journal","source","pin","checkpoint","trusted_public_b64",
              "trusted_digest","expected_tip","expected_challenge",
              "expected_original_sha","expected_sequence"}
    if not isinstance(request,dict) or set(request)!=expected:
        raise Hold("681 invalid recovery request")
    body={"domain":DOMAIN,"sequence":request["expected_sequence"],
          "tip":request["expected_tip"],
          "original_sha":request["expected_original_sha"],
          "checkpoint_digest":request["trusted_digest"],
          "challenge":request["expected_challenge"],
          "source_witness_sha":request["pin"]["witness_sha"]}
    return {"body":body,
            "public_key":base64.b64encode(pub_bytes(signer.public_key())).decode(),
            "signature":base64.b64encode(signer.sign(raw(body))).decode()}

def verify(request):
    if not isinstance(request,dict) or set(request)!={"recovery","anchor_path",
                   "trusted_anchor_sha","trusted_anchor_key_b64"}:
        raise Hold("681 invalid anchor request")
    recovery=request["recovery"]
    expected_sha=hex64(request["trusted_anchor_sha"])
    path=Path(request["anchor_path"])
    if path.is_symlink() or path.resolve()==Path(recovery["journal"]).resolve():
        raise Hold("681 unsafe anchor path")
    source=path.read_bytes()
    if H(source)!=expected_sha:raise Hold("681 retained external anchor digest mismatch")
    try:
        anchor=json.loads(source)
        if raw(anchor)!=source or set(anchor)!={"body","public_key","signature"}:
            raise Hold("681 invalid canonical anchor")
        body=anchor["body"]
        if set(body)!={"domain","sequence","tip","original_sha",
                      "checkpoint_digest","challenge","source_witness_sha"}:
            raise Hold("681 malformed anchor body")
        if body["domain"]!=DOMAIN:raise Hold("681 anchor domain mismatch")
        trusted_key=base64.b64decode(request["trusted_anchor_key_b64"],validate=True)
        if base64.b64decode(anchor["public_key"],validate=True)!=trusted_key:
            raise Hold("681 independently pinned key mismatch")
        signature=base64.b64decode(anchor["signature"],validate=True)
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature,raw(body))
        comparison={"sequence":recovery["expected_sequence"],
                    "tip":recovery["expected_tip"],
                    "original_sha":recovery["expected_original_sha"],
                    "checkpoint_digest":recovery["trusted_digest"],
                    "challenge":recovery["expected_challenge"],
                    "source_witness_sha":recovery["pin"]["witness_sha"]}
        if any(body[key]!=value for key,value in comparison.items()):
            raise Hold("681 retained highwater or original mismatch")
    except Hold:
        raise
    except (ValueError,TypeError,KeyError,InvalidSignature) as exc:
        raise Hold("681 invalid signed anchor") from exc
    result=verify680(recovery)
    if result["tip"]!=body["tip"] or result["sequence"]!=body["sequence"]:
        raise Hold("681 journal rollback relative to retained anchor")
    return {"status":"LOCAL_RETAINED_ANCHOR_RECOVERY_WITNESS",
            "sequence":body["sequence"],"tip":body["tip"],
            "original_sha":body["original_sha"],
            "anchor_sha":expected_sha,"independent_finality":"HOLD"}

def main():
    try:
        print(json.dumps(verify(json.load(sys.stdin)),sort_keys=True))
        return 0
    except (Hold,ValueError,TypeError,KeyError,sqlite3.Error,OSError) as exc:
        print("HOLD: "+str(exc),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
