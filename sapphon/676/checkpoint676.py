"""SAPPHON-676: signed local checkpoint verified against an OUT-OF-BAND trusted digest.

A separate authority must retain the trusted digest and Ed25519 public key
for this to form an independent custody boundary. CI uses local fixtures.
"""
import base64,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from dual_highwater614 import H,Hold,raw,hex64,pub_bytes
from witness675 import verify as verify675

DOMAIN="SAPPHON-676-signed-checkpoint-v1"
GENESIS="0"*64

def make_checkpoint(pin,signer,sequence=1,previous=GENESIS):
    hex64(previous)
    if type(sequence) is not int or sequence<1:
        raise Hold("676 invalid sequence")
    if sequence==1 and previous!=GENESIS:
        raise Hold("676 genesis predecessor mismatch")
    if sequence>1 and previous==GENESIS:
        raise Hold("676 missing predecessor")
    body={"domain":DOMAIN,"sequence":sequence,"previous":previous,
          "challenge":pin["challenge"],"highwater":pin["highwater"],
          "commitment":pin["commitment"],
          "original_sha":H(base64.b64decode(pin["original_b64"],validate=True)),
          "witness_sha":pin["witness_sha"],"parent_path":pin["parent_path"]}
    message=raw(body)
    return {"body":body,"public_key":base64.b64encode(pub_bytes(signer.public_key())).decode(),
            "signature":base64.b64encode(signer.sign(message)).decode()}

def verify_checkpoint(path,pin,checkpoint_path,trusted_public,trusted_digest,
                      expected_sequence=1,expected_previous=GENESIS):
    hex64(trusted_digest);hex64(expected_previous)
    if type(expected_sequence) is not int or expected_sequence<1:
        raise Hold("676 invalid expected sequence")
    checkpoint_path=Path(checkpoint_path)
    if checkpoint_path.is_symlink():
        raise Hold("676 checkpoint symlink forbidden")
    source=checkpoint_path.read_bytes()
    if H(source)!=trusted_digest:
        raise Hold("676 external checkpoint digest mismatch")
    try:
        checkpoint=json.loads(source)
        if raw(checkpoint)!=source or set(checkpoint)!={"body","public_key","signature"}:
            raise Hold("676 checkpoint noncanonical or malformed")
        body=checkpoint["body"]
        if set(body)!={"domain","sequence","previous","challenge","highwater",
                      "commitment","original_sha","witness_sha","parent_path"}:
            raise Hold("676 checkpoint body malformed")
        if body["domain"]!=DOMAIN:
            raise Hold("676 checkpoint domain mismatch")
        if (body["sequence"],body["previous"])!=(expected_sequence,expected_previous):
            raise Hold("676 checkpoint predecessor or sequence rollback")
        pub=base64.b64decode(checkpoint["public_key"],validate=True)
        signature=base64.b64decode(checkpoint["signature"],validate=True)
        if pub!=trusted_public:
            raise Hold("676 external public key mismatch")
        Ed25519PublicKey.from_public_bytes(trusted_public).verify(signature,raw(body))
        comparison={"challenge":pin["challenge"],"highwater":pin["highwater"],
                    "commitment":pin["commitment"],
                    "original_sha":H(base64.b64decode(pin["original_b64"],validate=True)),
                    "witness_sha":pin["witness_sha"],"parent_path":pin["parent_path"]}
        if any(body[key]!=value for key,value in comparison.items()):
            raise Hold("676 checkpoint signed original/highwater mismatch")
    except Hold:
        raise
    except (ValueError,TypeError,KeyError,InvalidSignature) as exc:
        raise Hold("676 invalid signed checkpoint") from exc
    observation=verify675(path,pin)
    return {"status":"SIGNED_CHECKPOINT_LOCAL_WITNESS",
            "checkpoint_digest":trusted_digest,"sequence":expected_sequence,
            "original_sha":observation["original_sha"],"commitment":body["commitment"],
            "independent_finality":"HOLD"}
