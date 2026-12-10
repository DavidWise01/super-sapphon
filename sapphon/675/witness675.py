"""SAPPHON-675: separate-process, read-only local commitment witness.

The caller supplies trusted expected values outside the inspected journal.
This is NOT independent custody or standalone Ed25519 source validation.
"""
import base64,hashlib,json,sqlite3,sys
from pathlib import Path

DOMAIN="SAPPHON-674-once-pinned-recovery-acknowledgment-admission-v1"
def raw(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def digest(x):return hashlib.sha256(x).hexdigest()
class WitnessHold(ValueError):pass

def verify(path,pin):
    required={"challenge","highwater","commitment","original_b64","witness_sha","parent_path"}
    if set(pin)!=required:raise WitnessHold("untrusted pin shape")
    original=base64.b64decode(pin["original_b64"],validate=True)
    if raw(json.loads(original))!=original:raise WitnessHold("noncanonical pinned original")
    db=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        binding=db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
        if binding!=(pin["parent_path"],pin["witness_sha"]):
            raise WitnessHold("enrollment binding mismatch")
        rows=db.execute("""SELECT ordinal,challenge,selected_path,
              acknowledgment_sequence,acknowledgment_highwater,predecessor,
              acknowledgment_challenge,recovery_challenge,recovery_commitment,
              receipt_highwater,original,original_sha,commitment
              FROM admissions ORDER BY ordinal""").fetchall()
        matches=[]
        seen_challenges=set();seen_tips=set()
        for position,row in enumerate(rows,1):
            (ordinal,challenge,selected,seq,tip,prior,ack_challenge,
             recovery_challenge,recovery_commitment,receipt,source,source_sha,
             commitment)=row
            if ordinal!=position or challenge in seen_challenges or tip in seen_tips:
                raise WitnessHold("history discontinuity or duplicate")
            seen_challenges.add(challenge);seen_tips.add(tip)
            if not isinstance(source,bytes) or digest(source)!=source_sha:
                raise WitnessHold("retained original digest mismatch")
            if raw(json.loads(source))!=source:raise WitnessHold("retained original noncanonical")
            body={"domain":DOMAIN,"challenge":challenge,"selected_path":selected,
                  "acknowledgment_sequence":seq,"acknowledgment_highwater":tip,
                  "predecessor":prior,"acknowledgment_challenge":ack_challenge,
                  "recovery_challenge":recovery_challenge,
                  "recovery_commitment":recovery_commitment,
                  "receipt_highwater":receipt,"original_sha":source_sha,
                  "witness_sha":pin["witness_sha"]}
            if digest(raw(body))!=commitment:
                raise WitnessHold("retained commitment mismatch")
            if challenge==pin["challenge"]:
                if (tip,commitment,source)!=(pin["highwater"],pin["commitment"],original):
                    raise WitnessHold("trusted expected original mismatch")
                matches.append(position)
        if len(matches)!=1:raise WitnessHold("expected admission absent or duplicated")
        return {"status":"READ_ONLY_LOCAL_WITNESS","ordinal":matches[0],
                "count":len(rows),"commitment":pin["commitment"],
                "original_sha":digest(original),"independent_finality":"HOLD"}
    finally:db.close()

def main():
    try:
        request=json.load(sys.stdin)
        if set(request)!={"path","pin"}:raise WitnessHold("invalid request")
        result=verify(request["path"],request["pin"])
        print(json.dumps(result,sort_keys=True))
        return 0
    except (WitnessHold,ValueError,TypeError,KeyError,sqlite3.Error) as exc:
        print("HOLD: "+str(exc),file=sys.stderr)
        return 2
if __name__=="__main__":sys.exit(main())
