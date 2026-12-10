"""SAPPHON-671: one-use durable acknowledgment succession of exact recovered 670 receipts.

The SQLite WAL/FULL chain commits an acknowledgment challenge, exact signed
original bytes, the original SAPPHON-670 admission commitment and receipt
highwater, and the previous SAPPHON-671 highwater. All rows are reverified
against the retained original 670 admission. CI pins are local synthetic data.
"""
import json,sqlite3
from pathlib import Path
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-671-recovered-receipt-acknowledgment-succession-v1"

def digest(x):
    if not isinstance(x,str) or not HASH.fullmatch(x):
        raise Hold("671 retained digest required")
    return x

class Acknowledgments671:
    def __init__(self,path,parent670):
        self.path=Path(path);self.parent=parent670
        if self.path.is_symlink() or self.path.resolve()==parent670.path.resolve():
            raise Hold("671 unsafe journal path")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
               id INTEGER PRIMARY KEY CHECK(id=1),
               parent_path TEXT NOT NULL,witness_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS acknowledgments(
               sequence INTEGER PRIMARY KEY,
               challenge TEXT UNIQUE NOT NULL,
               recovery_challenge TEXT UNIQUE NOT NULL,
               admission_commitment TEXT UNIQUE NOT NULL,
               receipt_highwater TEXT UNIQUE NOT NULL,
               original BLOB NOT NULL,
               previous TEXT NOT NULL,
               highwater TEXT UNIQUE NOT NULL)""")
            expected=(str(parent670.path.resolve()),parent670.parent.parent.parent.witness_sha)
            self.db.execute("BEGIN IMMEDIATE")
            prior=self.db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
            if prior is None:self.db.execute("INSERT INTO binding VALUES(1,?,?)",expected)
            elif prior!=expected:raise Hold("671 parent witness binding changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise
    def close(self):self.db.close()
    def latest(self):
        rows=self.db.execute("""SELECT sequence,challenge,recovery_challenge,
               admission_commitment,receipt_highwater,original,previous,highwater
               FROM acknowledgments ORDER BY sequence""").fetchall()
        previous=GENESIS
        for n,row in enumerate(rows,1):
            seq,challenge,recovery_challenge,commitment,receipt,original,prior,tip=row
            if seq!=n or prior!=previous:
                raise Hold("671 receipt acknowledgment ancestry altered")
            try:decoded=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("671 retained original malformed") from exc
            if raw(decoded)!=original:
                raise Hold("671 noncanonical original signed witness bytes")
            payload={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                     "recovery_challenge":recovery_challenge,
                     "admission_commitment":commitment,"receipt_highwater":receipt,
                     "original_sha":H(original),"previous":prior,
                     "witness_sha":self.parent.parent.parent.parent.witness_sha}
            if H(raw(payload))!=tip:
                raise Hold("671 retained receipt acknowledgment changed")
            self.parent.reconcile(recovery_challenge,commitment,receipt,original)
            previous=tip
        return len(rows),previous
    def consume(self,challenge,recovery_challenge,admission_commitment,
                receipt_highwater,exact_original,retained_previous):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("671 one-use acknowledgment challenge required")
        for value in (admission_commitment,receipt_highwater,retained_previous):digest(value)
        if not isinstance(exact_original,bytes):
            raise Hold("671 exact original signed bytes required")
        self.parent.reconcile(recovery_challenge,admission_commitment,
                              receipt_highwater,exact_original)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n,previous=self.latest()
            if previous!=retained_previous:
                raise Hold("671 retained historical highwater predecessor mismatch")
            if self.db.execute("SELECT 1 FROM acknowledgments WHERE challenge=?",
                               (challenge,)).fetchone():
                raise Hold("671 acknowledgment challenge replay")
            if self.db.execute("""SELECT 1 FROM acknowledgments WHERE
                   recovery_challenge=? OR admission_commitment=?
                   OR receipt_highwater=?""",
                   (recovery_challenge,admission_commitment,receipt_highwater)).fetchone():
                raise Hold("671 recovered receipt already acknowledged")
            seq=n+1
            payload={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                     "recovery_challenge":recovery_challenge,
                     "admission_commitment":admission_commitment,
                     "receipt_highwater":receipt_highwater,
                     "original_sha":H(exact_original),"previous":previous,
                     "witness_sha":self.parent.parent.parent.parent.witness_sha}
            tip=H(raw(payload))
            self.db.execute("INSERT INTO acknowledgments VALUES(?,?,?,?,?,?,?,?)",
                  (seq,challenge,recovery_challenge,admission_commitment,
                   receipt_highwater,exact_original,previous,tip))
            self.db.execute("COMMIT")
            return {"status":"RECOVERED_RECEIPT_ACKNOWLEDGED_ONCE",
                    "sequence":seq,"highwater":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,sequence,retained_highwater,challenge,admission_commitment):
        digest(retained_highwater);digest(admission_commitment)
        n,tip=self.latest()
        if type(sequence) is not int or n!=sequence or tip!=retained_highwater:
            raise Hold("671 retained historical acknowledgment rollback")
        row=self.db.execute("""SELECT original,admission_commitment
                   FROM acknowledgments WHERE sequence=? AND challenge=?""",
                   (sequence,challenge)).fetchone()
        if row is None or row[1]!=admission_commitment:
            raise Hold("671 original acknowledgment identity mismatch")
        return {"status":"EXACT_RECOVERED_RECEIPT_ACK_READBACK",
                "original":row[0],"highwater":tip,"independent_finality":"HOLD"}
