"""SAPPHON-646 — externally enrolled custodian evidence admission gate.

No private custodian key or custodian highwater is generated or enrolled in
production by this module. Independent custody must supply an already trusted
public key and an independently retained checkpoint digest OUTSIDE GitHub.
CI tests use a simulated custodian and therefore never assert external finality.

The caller must obtain trusted_highwater independently on EVERY verification.
This module cannot attest an operator's administrative independence.
"""
import base64
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from public_checkpoint645 import COMMIT,DIGEST,URL,verify_checkpoint

DOMAIN="SAPPHON-646-independent-custodian-v1"
FIELDS={"domain","identity","sequence","source_commit","source_sha256",
        "source_url","checkpoint645_digest","previous_external",
        "custodian_sha","operator_domain"}

def payload(identity,sequence,checkpoint_digest,previous,public,operator_domain):
    if not isinstance(identity,str) or not identity:raise Hold("custodian identity required")
    if type(sequence) is not int or sequence<1:raise Hold("custodian sequence invalid")
    for v in (checkpoint_digest,previous):
        if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
            raise Hold("custodian digest invalid")
    if not isinstance(operator_domain,str) or not operator_domain.strip():
        raise Hold("operator domain enrollment required")
    return {"domain":DOMAIN,"identity":identity,"sequence":sequence,
            "source_commit":COMMIT,"source_sha256":DIGEST,"source_url":URL,
            "checkpoint645_digest":checkpoint_digest,"previous_external":previous,
            "custodian_sha":H(pub_bytes(public)),"operator_domain":operator_domain}

def verify_evidence(evidence,enrolled_public,enrolled_identity,
                    enrolled_operator,checkpoint645_digest,
                    trusted_highwater,sequence=1,previous=GENESIS):
    """Fail closed without a trusted external tip supplied by the caller."""
    if enrolled_public is None or not isinstance(trusted_highwater,str):
        raise Hold("independently enrolled public key and retained highwater required")
    if not isinstance(evidence,dict) or set(evidence)!={"body","signature"}:
        raise Hold("external custodian signed evidence required")
    b=evidence["body"]
    if not isinstance(b,dict) or set(b)!=FIELDS:
        raise Hold("external custodian fields invalid")
    expected=payload(enrolled_identity,sequence,checkpoint645_digest,
                     previous,enrolled_public,enrolled_operator)
    if b!=expected:
        raise Hold("external custodian identity, source or ancestry mismatch")
    try:
        token=base64.b64decode(evidence["signature"],validate=True)
        if len(token)!=64:raise ValueError("signature length")
        enrolled_public.verify(token,raw(b))
    except Exception as exc:
        raise Hold("external custodian signature invalid") from exc
    tip=H(raw(evidence))
    if tip!=trusted_highwater:
        raise Hold("externally retained highwater mismatch: rollback or fork")
    return tip

def admit(evidence,enrolled_public,enrolled_identity,enrolled_operator,
          checkpoint645_record,checkpoint645_public,source_bytes,
          independently_retained_tip,expected_checkpoint645_tip,
          sequence=1,previous=GENESIS):
    # The 645 checkpoint is never trusted just because it appears in the
    # same locally restored file as 646 evidence.
    checkpoint_tip=verify_checkpoint(checkpoint645_record,
              checkpoint645_public,source_bytes,expected_checkpoint645_tip)
    tip=verify_evidence(evidence,enrolled_public,enrolled_identity,
          enrolled_operator,checkpoint_tip,independently_retained_tip,
          sequence,previous)
    return {"status":"SIGNED_CUSTODIAN_EVIDENCE_VALID",
            "external_tip":tip,"independent_finality":"HOLD",
            "operator_independence_verified":False}

# Only for simulated adversarial fixtures; this is not an enrollment operation.
def fixture_sign(key,identity,checkpoint_digest,operator_domain,
                 sequence=1,previous=GENESIS):
    body=payload(identity,sequence,checkpoint_digest,previous,
                 key.public_key(),operator_domain)
    return {"body":body,"signature":base64.b64encode(key.sign(raw(body))).decode()}
