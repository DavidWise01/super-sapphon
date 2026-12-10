"""SAPPHON-651: retained-highwater recovery branch audit.

All candidate journals are read independently against 648 enrollment and
complete 649 signature ancestry. The caller must supply a separately retained
(sequence, digest) pin; a reconstructed local candidate cannot authorize its
own highwater. CI pins are fixtures, not independently operated custody.
"""
from pathlib import Path
from dual_highwater614 import Hold,raw,H
from checkpoint619 import GENESIS
from recovery650 import Recovery650

def qualify_branches(enrollment, candidates, retained_sequence, retained_tip,
                     expected_predecessor=None):
    if (type(retained_sequence) is not int or retained_sequence<1
        or not isinstance(retained_tip,str) or len(retained_tip)!=64):
        raise Hold("651 trusted retained highwater required")
    if expected_predecessor is None:
        raise Hold("651 retained predecessor required")
    if not candidates or len(candidates)>16:
        raise Hold("651 candidate inventory invalid")
    paths=[Path(x) for x in candidates]
    if len({p.resolve() for p in paths})!=len(paths):
        raise Hold("651 duplicate candidate path")
    qualified=[]
    refused=[]
    for path in paths:
        if not path.exists() or path.is_symlink() or path.resolve()==enrollment.path.resolve():
            refused.append({"path":str(path),"reason":"missing or unsafe candidate"})
            continue
        try:
            j=Recovery650(path,enrollment)
            try:
                sequence,tip=j.latest()
                if sequence==retained_sequence and tip==retained_tip:
                    receipt=j.db.execute("SELECT previous,record,digest FROM receipts WHERE seq=?",
                                         (sequence,)).fetchone()
                    if receipt is None or receipt[0]!=expected_predecessor or H(receipt[1])!=tip:
                        raise Hold("651 original predecessor mismatch")
                    qualified.append((path,receipt[1]))
                else:
                    refused.append({"path":str(path),"reason":"retained highwater mismatch"})
            finally:
                j.close()
        except Exception as exc:
            refused.append({"path":str(path),"reason":str(exc)})
    if len(qualified)!=1:
        raise Hold("651 no unique independently pinned recovery branch")
    selected,original=qualified[0]
    return {"status":"EXACT_RECOVERY_BRANCH_VERIFIED",
            "selected":str(selected),"sequence":retained_sequence,
            "tip":retained_tip,"exact_receipt":original,
            "refused_count":len(refused),"independent_finality":"HOLD"}
