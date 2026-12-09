"""SAPPHON-635: signed caller-retained pin required for every 634 admission.

This is a protocol model. The pin authority must retain its state outside the
rollback domain of the 634 SQLite journal. The included tests simulate that
separation; they do not establish independently operated external custody.
"""
import base64
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from custody_challenge634 import verify_response

DOMAIN="SAPPHON-635-retained-pin-v1"

def pin_payload(identity,seq,tip):
    if type(seq) is not int or seq<0: raise Hold("invalid retained pin sequence")
    if not isinstance(tip,str) or len(tip)!=64 or any(c not in "0123456789abcdef" for c in tip):
        raise Hold("invalid retained pin digest")
    return {"domain":DOMAIN,"identity":identity,"sequence":seq,"tip":tip}

def sign_pin(key,identity,seq,tip):
    body=pin_payload(identity,seq,tip)
    return {"body":body,"signature":base64.b64encode(key.sign(raw(body))).decode()}

def verify_pin(pin,public,identity):
    if not isinstance(pin,dict) or set(pin)!={"body","signature"}:
        raise Hold("retained pin required")
    b=pin["body"]
    if not isinstance(b,dict) or set(b)!={"domain","identity","sequence","tip"}:
        raise Hold("retained pin fields invalid")
    if b["domain"]!=DOMAIN or b["identity"]!=identity:
        raise Hold("retained pin identity mismatch")
    pin_payload(identity,b["sequence"],b["tip"])
    try:
        sig=base64.b64decode(pin["signature"],validate=True)
        if len(sig)!=64: raise ValueError("signature length")
        public.verify(sig,raw(b))
    except Exception as exc:
        raise Hold("retained pin signature invalid") from exc
    return b["sequence"],b["tip"]

class PinnedCustody635:
    """Fail closed on missing, stale, forged or advanced trusted pin.

    The caller MUST obtain the latest pin from an independently retained
    authority on each request. Returning the next signed pin is not itself
    proof it has been durably enrolled; the external authority must ack it.
    """
    def __init__(self,service634,pin_public,identity):
        self.service=service634
        self.pin_public=pin_public
        self.identity=identity

    def respond(self,pin,nonce,ordinal,checkpoint,client_signature,
                retained_previous=None,previous_checkpoint=None,
                previous_ack=None,original_journal=None):
        seq,tip=verify_pin(pin,self.pin_public,self.identity)
        local=self.service.latest()
        expected=(0,GENESIS) if local is None else (local[0],local[1])
        if (seq,tip)!=expected:
            raise Hold("retained pin and local journal diverged: rollback or unanchored commit")
        if seq==0:
            if retained_previous is not None:
                raise Hold("genesis pin forbids previous response")
        else:
            if retained_previous is None:
                raise Hold("authenticated retained predecessor required")
            digest=verify_response(retained_previous,self.service.public,
                    self.service.client,self.service.identity)
            if digest!=tip:
                raise Hold("retained predecessor does not match trusted pin")
        result=self.service.respond(nonce,ordinal,checkpoint,client_signature,
                     retained_previous,previous_checkpoint,previous_ack,original_journal)
        return {**result,"pin_pending":{"sequence":seq+1,"tip":result["tip"]},
                "pin_acknowledged":False,"independent_custody":"HOLD"}
