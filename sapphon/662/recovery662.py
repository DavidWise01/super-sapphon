"""SAPPHON-662: interrupted 661 acknowledgment-branch admission.

Hard process exits are CI-only, at the INSERT/COMMIT boundary. A separately
retained commitment and original signed witness bytes are required for
read-only recovery. Independent custody and physical power loss remain HOLD.
"""
import os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from admission661 import Admission661,DOMAIN,digest
from selection660 import select_acknowledgment

class Recovery662(Admission661):
    def interruptible_admit(self,token,candidates,sequence,checkpoint,predecessor,
                            ack_challenge,admission_commitment,witness_tip,original,
                            interruption=None):
        if interruption not in (None,"before_commit","after_commit"):
            raise Hold("662 invalid interruption boundary")
        if interruption is not None and os.environ.get("SAPPHON662_CI_EXIT")!="1":
            raise Hold("662 interruption is CI-only")
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("662 one-use admission token invalid")
        for h in (checkpoint,predecessor,admission_commitment,witness_tip):digest(h)
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("662 self candidate refused")
        selected=select_acknowledgment(self.parent,candidates,sequence,checkpoint,
                            predecessor,ack_challenge,admission_commitment,witness_tip,original)
        branch=str(Path(selected["selected"]).resolve())
        payload={"domain":DOMAIN,"token":token,"branch":branch,
                 "sequence":sequence,"checkpoint":checkpoint,
                 "predecessor":predecessor,"ack_challenge":ack_challenge,
                 "admission_commitment":admission_commitment,"witness_tip":witness_tip,
                 "original_sha":H(original),"witness_key":self.parent.witness_sha}
        commitment=H(raw(payload))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM selections WHERE token=?",(token,)).fetchone():
                raise Hold("662 durable one-use token replay")
            if self.db.execute("SELECT 1 FROM selections WHERE checkpoint=?",(checkpoint,)).fetchone():
                raise Hold("662 acknowledgment checkpoint already consumed")
            self.db.execute("""INSERT INTO selections(token,branch_path,sequence,checkpoint,
                 predecessor,ack_challenge,admission_commitment,witness_tip,
                 original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                 (token,branch,sequence,checkpoint,predecessor,ack_challenge,
                  admission_commitment,witness_tip,original,H(original),commitment))
            if interruption=="before_commit":os._exit(83)
            self.db.execute("COMMIT")
            if interruption=="after_commit":os._exit(84)
            return {"status":"ACK_BRANCH_COMMITTED","commitment":commitment,
                    "checkpoint":checkpoint,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def reconcile(self,token,retained_commitment,expected_checkpoint,original):
        digest(retained_commitment);digest(expected_checkpoint)
        if not isinstance(original,bytes):
            raise Hold("662 original signed bytes required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,checkpoint,original,branch_path
                                  FROM selections WHERE token=?""",(token,)).fetchone()
            if row is None:raise Hold("662 committed selection absent")
            if row[:3]!=(retained_commitment,expected_checkpoint,original):
                raise Hold("662 retained signed original or commitment conflict")
            self.db.execute("COMMIT")
            return {"status":"EXACT_PRIOR_COMMIT_RECONCILED","commitment":row[0],
                    "checkpoint":row[1],"original":row[2],"branch":row[3],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
