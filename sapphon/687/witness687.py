"""SAPPHON-687 — independent-process read-only interrupted observation witness.

Caller-supplied trusted tip is required. This process does not constitute an
independently managed external custodian.
"""
import json,sqlite3,sys
from pathlib import Path
from dual_highwater614 import H,Hold,hex64,raw
from checkpoint676 import GENESIS
from registry685 import DOMAIN,NONCE
from witness684 import verify as verify_signed_ack

FIELDS={"registry","source_request","expected_registry_tip","expected_nonce",
        "expected_highwater","expected_anchor_sha","expected_sequence"}

def verify(req):
    if not isinstance(req,dict) or set(req)!=FIELDS:
        raise Hold("687 invalid witness request")
    for field in ("expected_registry_tip","expected_highwater","expected_anchor_sha"):
        hex64(req[field])
    seq=req["expected_sequence"]
    if type(seq) is not int or seq<1:raise Hold("687 invalid expected sequence")
    nonce=req["expected_nonce"]
    if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
        raise Hold("687 invalid expected nonce")
    journal=Path(req["registry"])
    source=Path(req["source_request"]["journal"])
    if journal.is_symlink() or journal.resolve()==source.resolve():
        raise Hold("687 unsafe witness registry")
    # Verify original signed acknowledgment and upstream anchor first.
    observed=verify_signed_ack(req["source_request"])
    if (observed["tip"],observed["anchor_sha"],observed["sequence"])!=(
        req["expected_highwater"],req["expected_anchor_sha"],seq):
        raise Hold("687 signed original or anchor mismatch")
    db=sqlite3.connect(journal.resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        rows=db.execute("""SELECT ordinal,nonce,predecessor,observed_highwater,
                  anchor_sha,receipt_sequence,commitment
                  FROM observations ORDER BY ordinal""").fetchall()
        last=GENESIS
        matching=[]
        for i,row in enumerate(rows,1):
            ordinal,challenge,previous,highwater,anchor,receipt_seq,commitment=row
            if ordinal!=i or receipt_seq!=i or previous!=last:
                raise Hold("687 predecessor or sequence rollback")
            if not isinstance(challenge,str) or NONCE.fullmatch(challenge) is None:
                raise Hold("687 invalid retained nonce")
            for value in (previous,highwater,anchor,commitment):hex64(value)
            body={"domain":DOMAIN,"ordinal":ordinal,"nonce":challenge,
                  "predecessor":previous,"observed_highwater":highwater,
                  "anchor_sha":anchor,"receipt_sequence":receipt_seq}
            if H(raw(body))!=commitment:
                raise Hold("687 altered retained observation")
            if challenge==nonce:
                if (ordinal,highwater,anchor,commitment)!=(
                    seq,req["expected_highwater"],req["expected_anchor_sha"],
                    req["expected_registry_tip"]):
                    raise Hold("687 expected original observation mismatch")
                matching.append(ordinal)
            last=commitment
        if last!=req["expected_registry_tip"]:
            raise Hold("687 retained highwater rollback")
        if len(matching)!=1:
            raise Hold("687 original observation absent or duplicated")
        return {"status":"READ_ONLY_LOCAL_OBSERVATION_RECOVERY_WITNESS",
                "sequence":seq,"registry_tip":last,
                "observed_highwater":observed["tip"],
                "anchor_sha":observed["anchor_sha"],
                "count":len(rows),"independent_finality":"HOLD"}
    finally:db.close()

def main():
    try:
        print(json.dumps(verify(json.load(sys.stdin)),sort_keys=True))
        return 0
    except (Hold,KeyError,ValueError,TypeError,sqlite3.Error,OSError) as exc:
        print("HOLD: "+str(exc),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
