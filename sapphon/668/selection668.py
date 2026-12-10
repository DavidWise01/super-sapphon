"""SAPPHON-668: exact pinned recovery-receipt checkpoint verification.

A candidate SAPPHON-667 receipt journal cannot supply its own trust anchor.
Compare full audited history with a separately supplied sequence, highwater,
predecessor and original signed witness bytes, requiring exactly one match.
CI pins are local fixtures, not independent external custodian evidence.
"""
from pathlib import Path
from dual_highwater614 import Hold
from enrollment_freshness648 import HASH
from receipts667 import Receipts667

def checked668(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("668 independently retained digest required")
    return value

def select_receipt668(parent666,candidates,sequence,highwater,predecessor,
                      challenge,nonce,commitment,acknowledgment_highwater,original):
    if type(sequence) is not int or sequence<1:
        raise Hold("668 retained receipt sequence invalid")
    for x in (highwater,predecessor,commitment,acknowledgment_highwater):
        checked668(x)
    if not isinstance(challenge,str) or not challenge or not isinstance(nonce,str) or not nonce:
        raise Hold("668 original receipt identity invalid")
    if not isinstance(original,bytes):
        raise Hold("668 exact signed receipt required")
    if not isinstance(candidates,(list,tuple)) or not 1<=len(candidates)<=16:
        raise Hold("668 candidate inventory out of bounds")
    paths=[Path(p) for p in candidates]
    if len({p.resolve() for p in paths})!=len(paths):
        raise Hold("668 duplicate candidate journal")
    # Original signed source must have been admitted by 666 independently of the 667 candidate.
    parent666.reconcile(nonce,commitment,acknowledgment_highwater,original)
    matches=[];refused=0
    for path in paths:
        if not path.is_file() or path.is_symlink() or path.resolve()==parent666.path.resolve():
            refused+=1;continue
        try:
            journal=Receipts667(path,parent666)
            try:
                n,tip=journal.latest()
                if (n,tip)!=(sequence,highwater):
                    refused+=1;continue
                row=journal.db.execute("""SELECT challenge,admission_nonce,
                       admission_commitment,acknowledgment_highwater,original,
                       previous,highwater FROM receipts WHERE sequence=?""",
                       (sequence,)).fetchone()
                expected=(challenge,nonce,commitment,acknowledgment_highwater,
                          original,predecessor,highwater)
                if row!=expected:
                    refused+=1;continue
                matches.append((str(path.resolve()),row[4]))
            finally:
                journal.close()
        except (Hold,TypeError,ValueError,KeyError):
            refused+=1
    if len(matches)!=1:
        raise Hold("668 no unique exact pinned recovery receipt")
    return {"status":"EXACT_PINNED_RECOVERY_RECEIPT_VERIFIED",
            "selected":matches[0][0],"sequence":sequence,
            "highwater":highwater,"original":matches[0][1],
            "refused":refused,"independent_finality":"HOLD"}
