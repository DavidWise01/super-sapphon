"""SAPPHON-684: fresh-interpreter read-only signed-acknowledgment witness.

Caller supplies out-of-band expected journal tip, original anchor evidence,
and trusted acknowledgment signer. CI retains these in local fixtures only.
"""
import base64,json,sqlite3,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from dual_highwater614 import H,Hold,hex64,raw
from anchor681 import verify as verify_anchor681
from succession682 import DOMAIN,NONCE
from checkpoint676 import GENESIS

REQUIRED={"journal","anchor_request","trusted_ack_public_b64","expected_tip",
          "expected_nonce","expected_signature_b64","expected_sequence"}

def verify(request):
    if not isinstance(request,dict) or set(request)!=REQUIRED:
        raise Hold("684 malformed witness request")
    expected_tip=hex64(request["expected_tip"])
    seq=request["expected_sequence"]
    if type(seq) is not int or seq<1:raise Hold("684 malformed expected sequence")
    nonce=request["expected_nonce"]
    if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
        raise Hold("684 malformed expected nonce")
    key=base64.b64decode(request["trusted_ack_public_b64"],validate=True)
    expected_signature=base64.b64decode(request["expected_signature_b64"],validate=True)
    if len(key)!=32 or len(expected_signature)!=64:
        raise Hold("684 malformed witness key or signature")
    # Recheck upstream signed-original and separately stored signed anchor.
    anchor=verify_anchor681(request["anchor_request"])
    journal=Path(request["journal"])
    if journal.is_symlink() or journal.resolve()==Path(request["anchor_request"]["anchor_path"]).resolve():
        raise Hold("684 unsafe journal path")
    db=sqlite3.connect(journal.resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        rows=db.execute("""SELECT sequence,nonce,predecessor,anchor_sha,
                  highwater,signature,ack_public,tip
                  FROM receipts ORDER BY sequence""").fetchall()
        previous=GENESIS
        matching=[]
        for ordinal,row in enumerate(rows,1):
            n,challenge,prior,anchor_sha,highwater,signature,public,tip=row
            if n!=ordinal or prior!=previous:
                raise Hold("684 signed acknowledgment predecessor rollback")
            if not isinstance(challenge,str) or NONCE.fullmatch(challenge) is None:
                raise Hold("684 malformed retained challenge")
            for v in (prior,anchor_sha,highwater,tip):hex64(v)
            if public!=key:
                raise Hold("684 retained signer changed")
            body={"domain":DOMAIN,"nonce":challenge,"predecessor":prior,
                  "sequence":n,"anchor_sha":anchor_sha,"highwater":highwater}
            try:Ed25519PublicKey.from_public_bytes(key).verify(signature,raw(body))
            except (InvalidSignature,ValueError) as exc:
                raise Hold("684 invalid retained acknowledgment signature") from exc
            commitment=H(raw({"body":body,"signature":base64.b64encode(signature).decode(),
                              "ack_public":base64.b64encode(public).decode()}))
            if commitment!=tip:raise Hold("684 altered acknowledgment commitment")
            if challenge==nonce:
                if (n,anchor_sha,highwater,signature,tip)!=(
                    seq,anchor["anchor_sha"],anchor["tip"],expected_signature,expected_tip):
                    raise Hold("684 expected original acknowledgment mismatch")
                matching.append(n)
            previous=tip
        if previous!=expected_tip:raise Hold("684 retained highwater rollback")
        if len(matching)!=1:raise Hold("684 expected acknowledgment absent or duplicated")
        return {"status":"READ_ONLY_LOCAL_SIGNED_ACK_WITNESS","sequence":seq,
                "tip":previous,"anchor_sha":anchor["anchor_sha"],
                "count":len(rows),"independent_finality":"HOLD"}
    finally:db.close()

def main():
    try:
        print(json.dumps(verify(json.load(sys.stdin)),sort_keys=True))
        return 0
    except (Hold,ValueError,TypeError,KeyError,OSError,sqlite3.Error) as exc:
        print("HOLD: "+str(exc),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
