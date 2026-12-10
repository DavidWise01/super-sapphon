"""SAPPHON-670: subprocess-hard-exit admission and exact cross-session recovery.

Extends SAPPHON-669's local SQLite WAL/FULL selection with deterministic
process exits at the INSERT/COMMIT boundary. These are process interruptions,
NOT physical power-loss tests or independent external custody proofs.
"""
import os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from admission669 import Admission669,DOMAIN
from selection668 import select_receipt668,checked668

class Recovery670(Admission669):
    def interruptible_consume(self,challenge,candidates,sequence,receipt_highwater,
            predecessor,receipt_challenge,admission_nonce,admission_commitment,
            acknowledgment_highwater,exact_original,interruption=None):
        if interruption not in (None,"before_commit","after_commit"):
            raise Hold("670 invalid interruption boundary")
        if interruption is not None and os.environ.get("SAPPHON670_CI_EXIT")!="1":
            raise Hold("670 subprocess exit restricted to CI")
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("670 one-use challenge invalid")
        for x in (receipt_highwater,predecessor,admission_commitment,
                  acknowledgment_highwater):checked668(x)
        if not isinstance(candidates,(list,tuple)):
            raise Hold("670 candidate inventory required")
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("670 self-admission journal refused")
        selected=select_receipt668(self.parent,candidates,sequence,receipt_highwater,
                   predecessor,receipt_challenge,admission_nonce,admission_commitment,
                   acknowledgment_highwater,exact_original)
        chosen=str(Path(selected["selected"]).resolve())
        body={"domain":DOMAIN,"challenge":challenge,"selected_path":chosen,
              "receipt_sequence":sequence,"receipt_highwater":receipt_highwater,
              "receipt_predecessor":predecessor,"receipt_challenge":receipt_challenge,
              "admission_nonce":admission_nonce,"admission_commitment":admission_commitment,
              "acknowledgment_highwater":acknowledgment_highwater,
              "original_sha":H(exact_original),
              "witness_sha":self.parent.parent.parent.witness_sha}
        commitment=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n=self.audit()
            if self.db.execute("SELECT 1 FROM admissions WHERE challenge=?",
                               (challenge,)).fetchone():
                raise Hold("670 durable admission challenge replay")
            if self.db.execute("SELECT 1 FROM admissions WHERE receipt_highwater=?",
                               (receipt_highwater,)).fetchone():
                raise Hold("670 recovered receipt highwater already consumed")
            self.db.execute("INSERT INTO admissions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (n+1,challenge,chosen,sequence,receipt_highwater,predecessor,
                 receipt_challenge,admission_nonce,admission_commitment,
                 acknowledgment_highwater,exact_original,H(exact_original),commitment))
            if interruption=="before_commit":os._exit(83)
            self.db.execute("COMMIT")
            if interruption=="after_commit":os._exit(84)
            return {"status":"RECOVERED_RECEIPT_ADMISSION_COMMITTED",
                    "commitment":commitment,"highwater":receipt_highwater,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def reconcile(self,challenge,retained_commitment,retained_highwater,exact_original):
        checked668(retained_commitment);checked668(retained_highwater)
        if not isinstance(exact_original,bytes):
            raise Hold("670 exact original signed receipt required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,receipt_highwater,original,
                 selected_path FROM admissions WHERE challenge=?""",(challenge,)).fetchone()
            if row is None:raise Hold("670 original committed admission absent")
            if row[:3]!=(retained_commitment,retained_highwater,exact_original):
                raise Hold("670 retained commitment, highwater or original conflict")
            self.db.execute("COMMIT")
            return {"status":"EXACT_COMMITTED_RECEIPT_RECONCILED",
                    "commitment":row[0],"highwater":row[1],"original":row[2],
                    "selected":row[3],"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
