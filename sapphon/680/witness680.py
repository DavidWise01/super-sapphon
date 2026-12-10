"""SAPPHON-680: standalone read-only recovery witness of 679 committed state.

Requires caller-supplied trusted highwater, signed checkpoint digest and key.
CI fixtures are local; this is NOT independent external custody.
"""
import base64,json,sqlite3,sys
from pathlib import Path
from dual_highwater614 import H,raw,Hold,hex64
from checkpoint676 import verify_checkpoint,GENESIS
from succession677 import DOMAIN as PIN_DOMAIN
from recovery679 import DOMAIN as CONSUMPTION_DOMAIN

def verify(request):
    required={"journal","source","pin","checkpoint","trusted_public_b64",
              "trusted_digest","expected_tip","expected_challenge",
              "expected_original_sha","expected_sequence"}
    if not isinstance(request,dict) or set(request)!=required:
        raise Hold("680 invalid witness request")
    seq=request["expected_sequence"]
    if type(seq) is not int or seq<1:raise Hold("680 invalid expected sequence")
    for key in ("trusted_digest","expected_tip","expected_original_sha"):
        hex64(request[key])
    key=base64.b64decode(request["trusted_public_b64"],validate=True)
    # Source-chain verification precedes journal observation.
    source=verify_checkpoint(request["source"],request["pin"],
           request["checkpoint"],key,request["trusted_digest"],
           expected_sequence=seq,expected_previous=GENESIS if seq==1 else request["pin"].get("expected_previous",GENESIS))
    if source["original_sha"]!=request["expected_original_sha"]:
        raise Hold("680 signed-original mismatch")
    journal=Path(request["journal"])
    if journal.is_symlink():raise Hold("680 journal symlink forbidden")
    db=sqlite3.connect(journal.resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        pins=db.execute("""SELECT seq,predecessor,checkpoint_digest,
                    original_sha,commitment,witness_sha,tip
                    FROM pins ORDER BY seq""").fetchall()
        consumed=db.execute("""SELECT challenge,seq,checkpoint_digest,
                    predecessor,prior_tip,resulting_tip,consumption_sha
                    FROM consumptions ORDER BY seq""").fetchall()
        if len(pins)!=len(consumed):
            raise Hold("680 orphaned pin or consumption")
        previous=GENESIS
        seen=set()
        matches=[]
        for i,(pin,c) in enumerate(zip(pins,consumed),1):
            n,prior,digest,original,commitment,witness,tip=pin
            challenge,cn,cdigest,cprior,cprevious,ctip,csha=c
            if n!=i or cn!=i or prior!=previous or cprior!=prior or cprevious!=prior:
                raise Hold("680 predecessor or sequence divergence")
            if challenge in seen:raise Hold("680 duplicated challenge")
            seen.add(challenge)
            if (cdigest,ctip)!=(digest,tip):raise Hold("680 consumption-to-pin divergence")
            pinbody={"domain":PIN_DOMAIN,"sequence":n,"predecessor":prior,
                     "checkpoint_digest":digest,"original_sha":original,
                     "commitment":commitment,"witness_sha":witness}
            if H(raw(pinbody))!=tip:raise Hold("680 altered pin commitment")
            consumptionbody={"domain":CONSUMPTION_DOMAIN,"challenge":challenge,
                  "sequence":n,"checkpoint_digest":digest,
                  "predecessor":prior,"resulting_tip":tip}
            if H(raw(consumptionbody))!=csha:raise Hold("680 altered consumption commitment")
            if challenge==request["expected_challenge"]:
                if (n,digest,original,tip,commitment,witness)!=(
                       seq,request["trusted_digest"],source["original_sha"],
                       request["expected_tip"],source["commitment"],request["pin"]["witness_sha"]):
                    raise Hold("680 expected committed original/highwater mismatch")
                matches.append(n)
            previous=tip
        if previous!=request["expected_tip"]:
            raise Hold("680 retained highwater rollback")
        if len(matches)!=1:raise Hold("680 expected challenge absent")
        return {"status":"INDEPENDENT_PROCESS_LOCAL_RECOVERY_WITNESS",
                "sequence":seq,"tip":previous,
                "original_sha":source["original_sha"],
                "count":len(consumed),"independent_finality":"HOLD"}
    finally:db.close()

def main():
    try:
        result=verify(json.load(sys.stdin))
        print(json.dumps(result,sort_keys=True))
        return 0
    except (Hold,ValueError,TypeError,KeyError,sqlite3.Error) as e:
        print("HOLD: "+str(e),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
