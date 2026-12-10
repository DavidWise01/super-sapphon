"""SAPPHON-669 durable one-use admission of exactly pinned recovered receipts.

The selected 668 journal, its original signed 666 evidence and the externally
supplied receipt highwater are stored atomically in a SQLite WAL/FULL record.
Every readback audits exact original 666 custody; independent external custody
is NOT established by synthetic CI fixture pins.
"""
import json,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from selection668 import select_receipt668,checked668

DOMAIN="SAPPHON-669-one-use-recovered-receipt-admission-v1"

class Admission669:
    def __init__(self,path,parent666):
        self.path=Path(path);self.parent=parent666
        if self.path.is_symlink() or self.path.resolve()==parent666.path.resolve():
            raise Hold("669 unsafe receipt-admission journal")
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
                receipt_sequence INTEGER NOT NULL,
                receipt_highwater TEXT UNIQUE NOT NULL,
                receipt_predecessor TEXT NOT NULL,
                receipt_challenge TEXT NOT NULL,
                admission_nonce TEXT NOT NULL,
                admission_commitment TEXT NOT NULL,
                acknowledgment_highwater TEXT NOT NULL,
                original BLOB NOT NULL,
                original_sha TEXT NOT NULL,
                commitment TEXT UNIQUE NOT NULL)""")
            expected=(str(parent666.path.resolve()),parent666.parent.parent.witness_sha)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO binding VALUES(1,?,?)",expected)
            elif old!=expected:raise Hold("669 enrolled original recovery source changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise
    def close(self):self.db.close()

    def audit(self):
        rows=self.db.execute("""SELECT ordinal,challenge,selected_path,
             receipt_sequence,receipt_highwater,receipt_predecessor,
             receipt_challenge,admission_nonce,admission_commitment,
             acknowledgment_highwater,original,original_sha,commitment
             FROM admissions ORDER BY ordinal""").fetchall()
        for n,row in enumerate(rows,1):
            (ordinal,challenge,selected,seq,highwater,previous,receipt_challenge,
             nonce,admcommit,ack,original,original_sha,commitment)=row
            if ordinal!=n or H(original)!=original_sha:
                raise Hold("669 retained original receipt or ordinal altered")
            try:obj=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("669 signed original malformed") from exc
            if raw(obj)!=original:raise Hold("669 original signed receipt noncanonical")
            body={"domain":DOMAIN,"challenge":challenge,"selected_path":selected,
                  "receipt_sequence":seq,"receipt_highwater":highwater,
                  "receipt_predecessor":previous,"receipt_challenge":receipt_challenge,
                  "admission_nonce":nonce,"admission_commitment":admcommit,
                  "acknowledgment_highwater":ack,"original_sha":original_sha,
                  "witness_sha":self.parent.parent.parent.witness_sha}
            if H(raw(body))!=commitment:raise Hold("669 retained admission commitment altered")
            self.parent.reconcile(nonce,admcommit,ack,original)
        return len(rows)

    def consume(self,challenge,candidates,sequence,receipt_highwater,
                predecessor,receipt_challenge,admission_nonce,
                admission_commitment,acknowledgment_highwater,exact_original):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("669 one-use challenge invalid")
        for value in (receipt_highwater,predecessor,
                      admission_commitment,acknowledgment_highwater):checked668(value)
        if not isinstance(candidates,(list,tuple)):
            raise Hold("669 candidate inventory required")
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("669 self-admission journal forbidden")
        selected=select_receipt668(self.parent,candidates,sequence,receipt_highwater,
                     predecessor,receipt_challenge,admission_nonce,
                     admission_commitment,acknowledgment_highwater,exact_original)
        path=str(Path(selected["selected"]).resolve())
        body={"domain":DOMAIN,"challenge":challenge,"selected_path":path,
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
            if self.db.execute("SELECT 1 FROM admissions WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("669 durable challenge replay")
            if self.db.execute("SELECT 1 FROM admissions WHERE receipt_highwater=?",
                               (receipt_highwater,)).fetchone():
                raise Hold("669 receipt highwater already consumed")
            self.db.execute("""INSERT INTO admissions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (n+1,challenge,path,sequence,receipt_highwater,predecessor,
                  receipt_challenge,admission_nonce,admission_commitment,
                  acknowledgment_highwater,exact_original,H(exact_original),commitment))
            self.db.execute("COMMIT")
            return {"status":"ONE_USE_RECOVERY_RECEIPT_ADMITTED",
                    "commitment":commitment,"highwater":receipt_highwater,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,challenge,retained_commitment,retained_highwater,exact_original):
        checked668(retained_commitment);checked668(retained_highwater)
        if not isinstance(exact_original,bytes):
            raise Hold("669 original signed receipt required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,receipt_highwater,original,selected_path
                FROM admissions WHERE challenge=?""",(challenge,)).fetchone()
            if row is None or row[:3]!=(retained_commitment,retained_highwater,exact_original):
                raise Hold("669 exact retained admission commitment mismatch")
            self.db.execute("COMMIT")
            return {"status":"EXACT_RECOVERY_RECEIPT_ADMISSION_READBACK",
                    "commitment":row[0],"highwater":row[1],
                    "original":row[2],"selected":row[3],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
