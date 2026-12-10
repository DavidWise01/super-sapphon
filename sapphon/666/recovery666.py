"""SAPPHON-666: process-interrupted one-use recovery-ack branch admission.

Real CI subprocess exits at INSERT-before-COMMIT or after-COMMIT-before-return.
Original 665 branch admission is recovered by pinned original bytes and
commitment; pins are local fixtures, not independently authenticated custody.
"""
import os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from admission665 import Admission665,DOMAIN
from selection664 import select_recovery_ack,sha

class Recovery666(Admission665):
    def interruptible_admit(self,nonce,candidates,seq,highwater,previous,
             challenge,token,admission_commitment,acknowledgment_checkpoint,
             original,interrupt=None):
        if interrupt not in (None,"before_commit","after_commit"):
            raise Hold("666 invalid interruption boundary")
        if interrupt is not None and os.environ.get("SAPPHON666_CI_EXIT")!="1":
            raise Hold("666 hard exit is CI-only")
        if not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
            raise Hold("666 one-use nonce invalid")
        for x in (highwater,previous,admission_commitment,acknowledgment_checkpoint):
            sha(x)
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("666 self-selected journal denied")
        selected=select_recovery_ack(self.parent,candidates,seq,highwater,
             previous,challenge,token,admission_commitment,
             acknowledgment_checkpoint,original)
        branch=str(Path(selected["selected"]).resolve())
        body={"domain":DOMAIN,"nonce":nonce,"branch":branch,"sequence":seq,
              "highwater":highwater,"predecessor":previous,"challenge":challenge,
              "admission_token":token,"admission_commitment":admission_commitment,
              "acknowledgment_checkpoint":acknowledgment_checkpoint,
              "original_sha":H(original),"witness_sha":self.parent.parent.witness_sha}
        commitment=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM selected WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("666 durable admission nonce replay")
            if self.db.execute("SELECT 1 FROM selected WHERE highwater=?",(highwater,)).fetchone():
                raise Hold("666 original recovery acknowledgment already consumed")
            self.db.execute("""INSERT INTO selected(nonce,branch_path,sequence,
                  highwater,predecessor,challenge,admission_token,
                  admission_commitment,acknowledgment_checkpoint,
                  original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (nonce,branch,seq,highwater,previous,challenge,token,
                   admission_commitment,acknowledgment_checkpoint,
                   original,H(original),commitment))
            if interrupt=="before_commit":os._exit(83)
            self.db.execute("COMMIT")
            if interrupt=="after_commit":os._exit(84)
            return {"status":"EXACT_RECOVERY_ACK_ADMITTED",
                    "commitment":commitment,"highwater":highwater,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def reconcile(self,nonce,retained_commitment,retained_highwater,exact_original):
        sha(retained_commitment);sha(retained_highwater)
        if not isinstance(exact_original,bytes):
            raise Hold("666 original signed witness bytes required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,highwater,original,branch_path
                                   FROM selected WHERE nonce=?""",(nonce,)).fetchone()
            if row is None:raise Hold("666 committed original admission absent")
            if row[:3]!=(retained_commitment,retained_highwater,exact_original):
                raise Hold("666 exact committed original or highwater conflict")
            self.db.execute("COMMIT")
            return {"status":"EXACT_PRIOR_RECOVERY_COMMIT_RECONCILED",
                    "commitment":row[0],"highwater":row[1],
                    "original":row[2],"branch":row[3],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
