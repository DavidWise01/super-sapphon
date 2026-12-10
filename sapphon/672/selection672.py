"""SAPPHON-672: externally-presented recovery receipt acknowledgment highwater.

Verify full 671 history against a separately provided pin: exact final
sequence, predecessor, original signed bytes and recovered 670 commitment.
Candidate journals do not authorize their own trust anchors. Fixture pins
are NOT evidence of an independent external custodian.
"""
from pathlib import Path
from dual_highwater614 import Hold
from enrollment_freshness648 import HASH
from acknowledgments671 import Acknowledgments671

def digest672(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("672 exact retained digest required")
    return value

def select_acknowledgment672(parent670,candidates,sequence,highwater,predecessor,
                             challenge,recovery_challenge,admission_commitment,
                             receipt_highwater,exact_original):
    if type(sequence) is not int or sequence<1:
        raise Hold("672 retained sequence invalid")
    for value in (highwater,predecessor,admission_commitment,receipt_highwater):
        digest672(value)
    if not isinstance(challenge,str) or not challenge or not isinstance(recovery_challenge,str) or not recovery_challenge:
        raise Hold("672 acknowledgment identities required")
    if not isinstance(exact_original,bytes):
        raise Hold("672 original signed bytes required")
    if not isinstance(candidates,(list,tuple)) or not 1<=len(candidates)<=16:
        raise Hold("672 bounded candidate journals required")
    paths=[Path(p) for p in candidates]
    if len({p.resolve() for p in paths})!=len(paths):
        raise Hold("672 duplicate candidate journal")
    parent670.reconcile(recovery_challenge,admission_commitment,
                        receipt_highwater,exact_original)
    matches=[];refused=0
    for path in paths:
        if not path.is_file() or path.is_symlink() or path.resolve()==parent670.path.resolve():
            refused+=1;continue
        try:
            journal=Acknowledgments671(path,parent670)
            try:
                n,tip=journal.latest()
                if (n,tip)!=(sequence,highwater):
                    refused+=1;continue
                row=journal.db.execute("""SELECT challenge,recovery_challenge,
                       admission_commitment,receipt_highwater,original,previous,highwater
                       FROM acknowledgments WHERE sequence=?""",(sequence,)).fetchone()
                expected=(challenge,recovery_challenge,admission_commitment,
                          receipt_highwater,exact_original,predecessor,highwater)
                if row!=expected:
                    refused+=1;continue
                matches.append((str(path.resolve()),row[4]))
            finally:
                journal.close()
        except (Hold,ValueError,TypeError,KeyError):
            refused+=1
    if len(matches)!=1:
        raise Hold("672 no unique pinned recovered receipt acknowledgment")
    return {"status":"EXACT_RECOVERED_RECEIPT_ACK_HISTORY_VERIFIED",
            "selected":matches[0][0],"sequence":sequence,
            "highwater":highwater,"original":matches[0][1],
            "refused":refused,"independent_finality":"HOLD"}
