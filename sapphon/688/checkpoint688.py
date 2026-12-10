"""SAPPHON-688: signed retained recovery-witness checkpoint.

A local detached checkpoint file plus separately supplied trusted SHA-256 and
Ed25519 key are fixture-based trust inputs, NOT an external custodian.
"""
import base64,json,sqlite3,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from dual_highwater614 import H,Hold,hex64,raw,pub_bytes
from witness687 import verify as verify687

DOMAIN="SAPPHON-688-signed-recovery-witness-checkpoint-v1"
WITNESS_FIELDS={"registry","source_request","expected_registry_tip",
                "expected_nonce","expected_highwater","expected_anchor_sha",
                "expected_sequence"}

def make_checkpoint(request,signer):
    if not isinstance(request,dict) or set(request)!=WITNESS_FIELDS:
        raise Hold("688 invalid witness input")
    witnessed=verify687(request)
    body={"domain":DOMAIN,"sequence":witnessed["sequence"],
          "registry_tip":witnessed["registry_tip"],
          "ack_highwater":witnessed["observed_highwater"],
          "anchor_sha":witnessed["anchor_sha"],
          "nonce":request["expected_nonce"],
          "registry_path_digest":H(str(Path(request["registry"]).resolve()).encode())}
    return {"body":body,
            "public_key":base64.b64encode(pub_bytes(signer.public_key())).decode(),
            "signature":base64.b64encode(signer.sign(raw(body))).decode()}

def verify(request):
    required={"witness_request","checkpoint_path","trusted_checkpoint_sha",
              "trusted_public_b64"}
    if not isinstance(request,dict) or set(request)!=required:
        raise Hold("688 invalid checkpoint request")
    witness=request["witness_request"]
    path=Path(request["checkpoint_path"])
    if path.is_symlink() or path.resolve()==Path(witness["registry"]).resolve():
        raise Hold("688 unsafe checkpoint location")
    trusted_digest=hex64(request["trusted_checkpoint_sha"])
    blob=path.read_bytes()
    if H(blob)!=trusted_digest:
        raise Hold("688 trusted signed-checkpoint digest mismatch")
    try:
        checkpoint=json.loads(blob)
        if raw(checkpoint)!=blob or set(checkpoint)!={"body","public_key","signature"}:
            raise Hold("688 noncanonical signed checkpoint")
        body=checkpoint["body"]
        if not isinstance(body,dict) or set(body)!={"domain","sequence",
            "registry_tip","ack_highwater","anchor_sha","nonce","registry_path_digest"}:
            raise Hold("688 malformed signed checkpoint body")
        if body["domain"]!=DOMAIN:raise Hold("688 checkpoint domain mismatch")
        for field in ("registry_tip","ack_highwater","anchor_sha","registry_path_digest"):
            hex64(body[field])
        if type(body["sequence"]) is not int or body["sequence"]<1:
            raise Hold("688 invalid signed checkpoint sequence")
        trusted_key=base64.b64decode(request["trusted_public_b64"],validate=True)
        if len(trusted_key)!=32 or base64.b64decode(checkpoint["public_key"],validate=True)!=trusted_key:
            raise Hold("688 trusted checkpoint signer mismatch")
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(
            base64.b64decode(checkpoint["signature"],validate=True),raw(body))
    except Hold:raise
    except (ValueError,TypeError,KeyError,InvalidSignature) as exc:
        raise Hold("688 invalid checkpoint signature") from exc
    binding={"sequence":witness["expected_sequence"],
             "registry_tip":witness["expected_registry_tip"],
             "ack_highwater":witness["expected_highwater"],
             "anchor_sha":witness["expected_anchor_sha"],
             "nonce":witness["expected_nonce"],
             "registry_path_digest":H(str(Path(witness["registry"]).resolve()).encode())}
    if any(body[key]!=value for key,value in binding.items()):
        raise Hold("688 signed checkpoint and expected highwater diverge")
    recovered=verify687(witness)
    if (recovered["registry_tip"],recovered["sequence"])!=(
        body["registry_tip"],body["sequence"]):
        raise Hold("688 retained journal rollback relative to checkpoint")
    return {"status":"SIGNED_LOCAL_RECOVERY_WITNESS_CHECKPOINT",
            "sequence":body["sequence"],"registry_tip":body["registry_tip"],
            "checkpoint_sha":trusted_digest,"independent_finality":"HOLD"}

def main():
    try:
        print(json.dumps(verify(json.load(sys.stdin)),sort_keys=True))
        return 0
    except (Hold,ValueError,TypeError,KeyError,OSError,sqlite3.Error) as exc:
        print("HOLD: "+str(exc),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
