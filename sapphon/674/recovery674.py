"""SAPPHON-674: one-use durable admission of pinned recovered receipt acknowledgments.

Bind the uniquely selected SAPPHON-672 acknowledgment branch to an exact
SAPPHON-670 original signed receipt, pinned sequence and predecessor, and
one-use admission challenge in a separate local SQLite WAL/FULL journal.
Local fixture pins do not establish independent custody.
"""
import json,sqlite3,os
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from selection672 import select_acknowledgment672,digest672

DOMAIN="SAPPHON-674-once-pinned-recovery-acknowledgment-admission-v1"

class Admission674:
    def __init__(self,path,parent670):
        self.path=Path(path);self.parent=parent670
        if self.path.is_symlink() or self.path.resolve()==parent670.path.resolve():
            raise Hold("674 unsafe admission journal path")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
                id INTEGER PRIMARY KEY CHECK(id=1),
                parent_path TEXT NOT NULL,witness_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS admissions(
                ordinal INTEGER PRIMARY KEY,
                challenge TEXT UNIQUE NOT NULL,
                selected_path TEXT NOT NULL,
                acknowledgment_sequence INTEGER NOT NULL,
                acknowledgment_highwater TEXT UNIQUE NOT NULL,
                predecessor TEXT NOT NULL,
                acknowledgment_challenge TEXT NOT NULL,
                recovery_challenge TEXT NOT NULL,
                recovery_commitment TEXT NOT NULL,
                receipt_highwater TEXT NOT NULL,
                original BLOB NOT NULL,
                original_sha TEXT NOT NULL,
                commitment TEXT UNIQUE NOT NULL)""")
            want=(str(parent670.path.resolve()),parent670.parent.parent.parent.witness_sha)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO binding VALUES(1,?,?)",want)
            elif old!=want:raise Hold("674 original recovery enrollment changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise
    def close(self):self.db.close()
    def audit(self):
        records=self.db.execute("""SELECT ordinal,challenge,selected_path,
              acknowledgment_sequence,acknowledgment_highwater,predecessor,
              acknowledgment_challenge,recovery_challenge,recovery_commitment,
              receipt_highwater,original,original_sha,commitment
              FROM admissions ORDER BY ordinal""").fetchall()
        for ordinal,row in enumerate(records,1):
            (n,challenge,selected,seq,tip,prior,ack_challenge,recovery_challenge,
             recovery_commitment,receipt,original,original_sha,commitment)=row
            if n!=ordinal or H(original)!=original_sha:
                raise Hold("674 retained signed original or ordinal altered")
            try:decoded=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("674 signed original malformed") from exc
            if raw(decoded)!=original:raise Hold("674 signed original noncanonical")
            body={"domain":DOMAIN,"challenge":challenge,"selected_path":selected,
                  "acknowledgment_sequence":seq,"acknowledgment_highwater":tip,
                  "predecessor":prior,"acknowledgment_challenge":ack_challenge,
                  "recovery_challenge":recovery_challenge,
                  "recovery_commitment":recovery_commitment,
                  "receipt_highwater":receipt,"original_sha":original_sha,
                  "witness_sha":self.parent.parent.parent.parent.witness_sha}
            if H(raw(body))!=commitment:raise Hold("674 retained admission commitment altered")
            self.parent.reconcile(recovery_challenge,recovery_commitment,receipt,original)
        return len(records)
    def interruptible_admit(self,challenge,candidates,sequence,highwater,predecessor,
              acknowledgment_challenge,recovery_challenge,recovery_commitment,
              receipt_highwater,original,interrupt=None):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("674 one-use challenge invalid")
        for x in (highwater,predecessor,recovery_commitment,receipt_highwater):digest672(x)
        if not isinstance(candidates,(list,tuple)):
            raise Hold("674 candidate inventory required")
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("674 cannot select its own admission journal")
        selected=select_acknowledgment672(self.parent,candidates,sequence,highwater,
                 predecessor,acknowledgment_challenge,recovery_challenge,
                 recovery_commitment,receipt_highwater,original)
        path=str(Path(selected["selected"]).resolve())
        body={"domain":DOMAIN,"challenge":challenge,"selected_path":path,
              "acknowledgment_sequence":sequence,"acknowledgment_highwater":highwater,
              "predecessor":predecessor,"acknowledgment_challenge":acknowledgment_challenge,
              "recovery_challenge":recovery_challenge,
              "recovery_commitment":recovery_commitment,
              "receipt_highwater":receipt_highwater,"original_sha":H(original),
              "witness_sha":self.parent.parent.parent.parent.witness_sha}
        commitment=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            ordinal=self.audit()+1
            if self.db.execute("SELECT 1 FROM admissions WHERE challenge=?",
                               (challenge,)).fetchone():
                raise Hold("674 durable admission challenge replay")
            if self.db.execute("SELECT 1 FROM admissions WHERE acknowledgment_highwater=?",
                               (highwater,)).fetchone():
                raise Hold("674 acknowledgment highwater already admitted")
            self.db.execute("INSERT INTO admissions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (ordinal,challenge,path,sequence,highwater,predecessor,
                acknowledgment_challenge,recovery_challenge,recovery_commitment,
                receipt_highwater,original,H(original),commitment))
            if interrupt == "before_commit" and os.environ.get("SAPPHON674_CI_EXIT") == "1":
                os._exit(83)
            self.db.execute("COMMIT")
            if interrupt == "after_commit" and os.environ.get("SAPPHON674_CI_EXIT") == "1":
                os._exit(84)
            return {"status":"ONE_USE_RECOVERED_ACK_ADMISSION",
                    "commitment":commitment,"highwater":highwater,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def admit(self,*args,**kwargs):
        return self.interruptible_admit(*args,**kwargs)
    def recover(self,challenge,retained_commitment,retained_highwater,original):
        digest672(retained_commitment);digest672(retained_highwater)
        if not isinstance(original,bytes):raise Hold("674 original signed bytes required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,acknowledgment_highwater,
                        original,selected_path FROM admissions WHERE challenge=?""",
                        (challenge,)).fetchone()
            if row is None or row[:3]!=(retained_commitment,retained_highwater,original):
                raise Hold("674 retained exact signed admission mismatch")
            self.db.execute("COMMIT")
            return {"status":"EXACT_RECOVERED_ACK_ADMISSION_READBACK",
                    "commitment":row[0],"highwater":row[1],
                    "original":row[2],"selected":row[3],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
