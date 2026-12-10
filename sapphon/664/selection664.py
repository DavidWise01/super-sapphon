"""SAPPHON-664: retained recovery-acknowledgment checkpoint branch verifier.

All candidate 663 journals are authenticated against the *caller supplied*
sequence, current highwater, exact predecessor, challenge, 662 admission
commitment, selected acknowledgment checkpoint and original signed receipt.
No candidate may generate the trusted pin used to select itself.

The caller's pin is synthetic in CI, not externally signed custody evidence.
"""
from pathlib import Path
from dual_highwater614 import H,Hold
from enrollment_freshness648 import HASH
from acknowledgments663 import Acknowledgments663

def sha(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("664 retained authenticated digest required")
    return value

def select_recovery_ack(parent662,candidates,sequence,highwater,predecessor,
                        challenge,admission_token,admission_commitment,
                        acknowledgment_checkpoint,exact_original):
    if type(sequence) is not int or sequence<1:
        raise Hold("664 trusted checkpoint sequence invalid")
    for digest in (highwater,predecessor,admission_commitment,acknowledgment_checkpoint):
        sha(digest)
    if not isinstance(challenge,str) or not challenge or not isinstance(admission_token,str) or not admission_token:
        raise Hold("664 original acknowledgment identity required")
    if not isinstance(exact_original,bytes):
        raise Hold("664 exact signed receipt bytes required")
    if not isinstance(candidates,(tuple,list)) or not 1<=len(candidates)<=16:
        raise Hold("664 bounded candidate inventory required")
    paths=[Path(p) for p in candidates]
    if len({p.resolve() for p in paths})!=len(paths):
        raise Hold("664 duplicate candidate journal")
    # The original admission must be retained independently of 663 candidates.
    parent662.reconcile(admission_token,admission_commitment,
                        acknowledgment_checkpoint,exact_original)
    matched=[];refused=0
    for path in paths:
        if (not path.is_file() or path.is_symlink()
            or path.resolve()==parent662.path.resolve()):
            refused+=1;continue
        try:
            journal=Acknowledgments663(path,parent662)
            try:
                n,tip=journal.latest() # full historical verification and exact 662 readback
                if (n,tip)!=(sequence,highwater):
                    refused+=1;continue
                row=journal.db.execute("""SELECT challenge,admission_token,
                    admission_commitment,acknowledgment_checkpoint,original,
                    predecessor,highwater FROM records WHERE sequence=?""",
                    (sequence,)).fetchone()
                expected=(challenge,admission_token,admission_commitment,
                          acknowledgment_checkpoint,exact_original,predecessor,highwater)
                if row!=expected:
                    refused+=1;continue
                matched.append((str(path.resolve()),row[4]))
            finally:
                journal.close()
        except (Hold,ValueError,TypeError,KeyError):
            refused+=1
    if len(matched)!=1:
        raise Hold("664 no unique pinned recovery acknowledgment branch")
    return {"status":"EXACT_RECOVERY_ACK_BRANCH_VERIFIED",
            "selected":matched[0][0],"sequence":sequence,
            "highwater":highwater,"original":matched[0][1],
            "refused":refused,"independent_finality":"HOLD"}
