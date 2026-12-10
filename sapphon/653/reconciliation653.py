"""SAPPHON-653: transaction-interruption recovery of one-use admissions.

Before-COMMIT and after-COMMIT hard exits are CI-only. The recovery API
never calls admit again: it reads the original receipt from the surviving
journal, checks the full admission audit and externally supplied digest,
and returns an acknowledgement of an already committed admission.

CI trusted pins are fixtures; external custody, power loss and remote
administrative independence remain unverified (HOLD).
"""
import os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from admission652 import Admission652,DOMAIN,checked_digest
from custody_branches651 import qualify_branches
from enrollment_freshness648 import NONCE

class Reconciliation653(Admission652):
    def interrupted_admit(self,token,candidates,sequence,tip,predecessor,
                          current_trusted_highwater,interrupt=None):
        if interrupt not in (None,"before_commit","after_commit"):
            raise Hold("653 unknown interruption boundary")
        if interrupt is not None and os.environ.get("SAPPHON653_CI_HARD_EXIT")!="1":
            raise Hold("653 fault injection not enabled")
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("653 one-use token invalid")
        if type(sequence) is not int or sequence<1:
            raise Hold("653 sequence invalid")
        checked_digest(tip,"highwater")
        checked_digest(predecessor,"predecessor")
        if current_trusted_highwater!=tip:
            raise Hold("653 externally retained highwater mismatch")
        for candidate in candidates:
            if Path(candidate).resolve()==self.path.resolve():
                raise Hold("653 self candidate denied")
        match=qualify_branches(self.enrollment,candidates,sequence,tip,predecessor)
        original=match["exact_receipt"]
        path=str(Path(match["selected"]).resolve())
        digest=H(original)
        if digest!=tip:raise Hold("653 original receipt mismatch")
        body={"domain":DOMAIN,"token":token,"path":path,"sequence":sequence,
              "predecessor":predecessor,"highwater":tip,
              "receipt_sha":digest,"enrollment_key":self.keysha}
        admission_sha=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM admissions WHERE token=?",(token,)).fetchone():
                raise Hold("653 durable token replay")
            if self.db.execute("""SELECT 1 FROM admissions WHERE
                selected_path=? AND sequence=? AND highwater=?""",(path,sequence,tip)).fetchone():
                raise Hold("653 receipt already consumed")
            self.db.execute("""INSERT INTO admissions(
                token,selected_path,sequence,predecessor,highwater,original,
                receipt_sha,admission_sha) VALUES(?,?,?,?,?,?,?,?)""",
                (token,path,sequence,predecessor,tip,original,digest,admission_sha))
            if interrupt=="before_commit":
                os._exit(83)
            self.db.execute("COMMIT")
            if interrupt=="after_commit":
                os._exit(84)
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        return {"status":"COMMITTED_ONE_USE_ADMISSION",
                "admission_sha":admission_sha,"independent_finality":"HOLD"}

    def reconcile(self,token,independently_retained_admission_sha,
                  expected_sequence,expected_source_highwater):
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("653 reconciliation token invalid")
        checked_digest(independently_retained_admission_sha,"admission digest")
        checked_digest(expected_source_highwater,"source highwater")
        if type(expected_sequence) is not int or expected_sequence<1:
            raise Hold("653 reconciled sequence invalid")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT sequence,highwater,original,admission_sha
                 FROM admissions WHERE token=?""",(token,)).fetchone()
            if (row is None or row[0]!=expected_sequence or
                row[1]!=expected_source_highwater or
                row[3]!=independently_retained_admission_sha or
                H(row[2])!=row[1]):
                raise Hold("653 original committed admission absent or conflicts with retained pins")
            # No update or additional consumption during reconciliation.
            result={"status":"PREVIOUS_COMMIT_RECONCILED",
                    "admission_sha":row[3],"sequence":row[0],
                    "exact_original":row[2],"independent_finality":"HOLD"}
            self.db.execute("COMMIT")
            return result
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
