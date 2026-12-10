"""SAPPHON-660: externally pinned acknowledgment checkpoint and fork audit.

Full 659 history is checked against original 658 admissions. The retention
pin is supplied by caller, never constructed from a candidate journal.
This CI model verifies consistency only; it does not authenticate the source
of that pin or prove separate administrative custody.
"""
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import HASH
from acknowledgments659 import Acknowledgments659

def checked(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("660 authenticated retained digest required")
    return value

def select_acknowledgment(admission658,candidates,sequence,highwater,predecessor,
                          challenge,admission_commitment,witness_tip,original):
    if type(sequence) is not int or sequence<1:
        raise Hold("660 retained sequence invalid")
    for value in (highwater,predecessor,admission_commitment,witness_tip):
        checked(value)
    if not isinstance(original,bytes) or H(original)!=witness_tip:
        raise Hold("660 original signed witness bytes conflict")
    if not isinstance(challenge,str) or not challenge:
        raise Hold("660 acknowledged challenge required")
    if not isinstance(candidates,(tuple,list)) or not 1<=len(candidates)<=16:
        raise Hold("660 bounded candidate inventory required")
    paths=[Path(p) for p in candidates]
    if len({p.resolve() for p in paths})!=len(paths):
        raise Hold("660 duplicate candidate journal")
    # Original signed witness receipt + 658 commitment must be authoritative.
    admission658.reconcile_from_original if False else None
    admission658.reconcile(
        admission658.db.execute("SELECT token FROM admitted WHERE commitment=?",
                                (admission_commitment,)).fetchone()[0]
        if admission658.db.execute("SELECT token FROM admitted WHERE commitment=?",
                                  (admission_commitment,)).fetchone() else "",
        admission_commitment,witness_tip,original)
    matched=[];refused=0
    for path in paths:
        if not path.is_file() or path.is_symlink() or path.resolve()==admission658.path.resolve():
            refused+=1;continue
        try:
            journal=Acknowledgments659(path,admission658)
            try:
                n,tip=journal.latest()
                if (n,tip)!=(sequence,highwater):
                    refused+=1;continue
                row=journal.db.execute("""SELECT challenge,admission_commitment,
                     witness_tip,original,previous,digest FROM acknowledgments
                     WHERE sequence=?""",(sequence,)).fetchone()
                if row is None or row!=(challenge,admission_commitment,witness_tip,original,predecessor,highwater):
                    refused+=1;continue
                matched.append((str(path.resolve()),row[3]))
            finally:journal.close()
        except (Hold,ValueError,TypeError,KeyError):
            refused+=1
    if len(matched)!=1:
        raise Hold("660 no unique exact pinned acknowledgment branch")
    return {"status":"PINNED_ACKNOWLEDGMENT_BRANCH_VERIFIED",
            "selected":matched[0][0],"sequence":sequence,
            "highwater":highwater,"original":matched[0][1],
            "rejected_candidates":refused,"independent_finality":"HOLD"}
