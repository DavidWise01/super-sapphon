"""SAPPHON-650: bounded transaction-interruption custody succession.

Hard-exit test hooks exist ONLY in an explicitly enabled CI subprocess.
Transaction admission verifies the signed 646 source, exact predecessor and
649 signed receipt. SQLite WAL + synchronous FULL offers transaction
recovery on the runner's filesystem; it does not establish power-loss
resilience on other storage, remote independent retention, or finality.
"""
import os
from challenge_succession649 import Succession649,body649,verify649
from external_custodian646 import verify_evidence
from dual_highwater614 import H,Hold,raw

class Recovery650(Succession649):
    def consume_interruptible(self,nonce,evidence,signed_response,
             current_external_tip,expected_retained_predecessor,
             interruption=None):
        if interruption not in (None,"before_commit","after_commit"):
            raise Hold("650 unsupported interruption")
        if interruption is not None and os.environ.get("SAPPHON650_CI_HARD_EXIT")!="1":
            raise Hold("650 fault injection not enabled")
        if current_external_tip!=self.tip:
            raise Hold("650 externally trusted highwater rollback")
        evidence_digest=verify_evidence(evidence,self.public,self.identity,
                    self.operator,self.checkpoint,self.tip)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            seq,prior=self.latest()
            if prior!=expected_retained_predecessor:
                raise Hold("650 stale externally retained predecessor")
            nextseq=seq+1
            expected=body649(self.identity,self.operator,self.endpoint,
                 self.checkpoint,self.public,nonce,nextseq,
                 evidence_digest,self.tip,prior)
            digest=verify649(signed_response,self.public,expected)
            if self.db.execute("SELECT 1 FROM receipts WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("650 durable nonce replay")
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",
                   (nextseq,nonce,prior,digest,evidence_digest,raw(signed_response)))
            if interruption=="before_commit":
                os._exit(73)  # test process dies with uncommitted WAL state
            self.db.execute("COMMIT")
            if interruption=="after_commit":
                os._exit(74)  # durable transaction; acknowledgment lost
            return {"sequence":nextseq,"digest":digest,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def exact_readback(self,expected_sequence,externally_retained_highwater):
        seq,tip=self.latest()
        if seq!=expected_sequence or tip!=externally_retained_highwater:
            raise Hold("650 retained highwater conflicts with recovered history")
        row=self.db.execute("SELECT record,digest FROM receipts WHERE seq=?",
                            (seq,)).fetchone()
        if row is None or H(row[0])!=row[1] or row[1]!=tip:
            raise Hold("650 exact original signed receipt missing")
        return {"sequence":seq,"digest":tip,"original_bytes":row[0],
                "independent_finality":"HOLD"}
