"""SAPPHON-658: process-interrupted witness admission and exact recovery.

os._exit fault injection is enabled only in a CI subprocess. Transaction
recovery is checked against a caller-supplied, separately retained admission
commitment and the exact original signed witness checkpoint bytes.
No remote independent custody or physical power-loss durability is claimed.
"""
import os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from admission657 import Admission657,DOMAIN,checked
from selection656 import select_branch

class Recovery658(Admission657):
    def interruptible_admit(self,token,candidates,sequence,tip,predecessor,
                            retained_654_tip,interrupt=None):
        if interrupt not in (None,"before_commit","after_commit"):
            raise Hold("658 unsupported interruption boundary")
        if interrupt is not None and os.environ.get("SAPPHON658_CI_EXIT")!="1":
            raise Hold("658 CI-only interruption disabled")
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("658 one-use challenge invalid")
        if type(sequence) is not int or sequence<1:
            raise Hold("658 sequence invalid")
        for value in (tip,predecessor,retained_654_tip):checked(value)
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("658 self selection denied")
        chosen=select_branch(self.parent,self.public,self.admission_sha,
                             candidates,sequence,tip,predecessor,retained_654_tip)
        original=chosen["original"]
        path=str(Path(chosen["selected"]).resolve())
        originalsha=H(original)
        if originalsha!=tip:
            raise Hold("658 exact original checkpoint mismatch")
        binding={"domain":DOMAIN,"token":token,"path":path,"sequence":sequence,
                 "tip":tip,"predecessor":predecessor,"source_654_tip":retained_654_tip,
                 "original_sha":originalsha,"witness_sha":self.witness_sha,
                 "admission_sha":self.admission_sha}
        commitment=H(raw(binding))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM admitted WHERE token=?",(token,)).fetchone():
                raise Hold("658 durable admission token replay")
            if self.db.execute("SELECT 1 FROM admitted WHERE tip=?",(tip,)).fetchone():
                raise Hold("658 signed checkpoint already consumed")
            self.db.execute("""INSERT INTO admitted(
                 token,branch_path,sequence,tip,predecessor,source_654_tip,
                 original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?)""",
                 (token,path,sequence,tip,predecessor,retained_654_tip,
                  original,originalsha,commitment))
            if interrupt=="before_commit":
                os._exit(83)
            self.db.execute("COMMIT")
            if interrupt=="after_commit":
                os._exit(84)
            return {"status":"WITNESS_ADMISSION_COMMITTED",
                    "commitment":commitment,"tip":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def reconcile(self,token,independently_retained_commitment,expected_tip,
                  expected_original_bytes):
        checked(independently_retained_commitment);checked(expected_tip)
        if not isinstance(expected_original_bytes,bytes) or H(expected_original_bytes)!=expected_tip:
            raise Hold("658 externally pinned original bytes mismatch")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,tip,original,branch_path
                                   FROM admitted WHERE token=?""",(token,)).fetchone()
            if row is None:
                raise Hold("658 original committed witness admission absent")
            if (row[0]!=independently_retained_commitment or row[1]!=expected_tip
                or row[2]!=expected_original_bytes):
                raise Hold("658 committed witness highwater or original conflict")
            # No writes and no re-consumption during reconciliation.
            self.db.execute("COMMIT")
            return {"status":"PRIOR_WITNESS_COMMIT_RECONCILED",
                    "commitment":row[0],"original":row[2],
                    "selected":row[3],"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
