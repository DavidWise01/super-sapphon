"""SAPPHON-652: durable one-use admission for exactly one recovery branch.

A trusted caller supplies a recovery tip and predecessor. The 651 verifier
examines candidate signed journals. One SQLite WAL/FULL transaction atomically
records the exact chosen receipt, its branch locator, predecessor, highwater,
and one-use admission token.

Trust limitations: the caller's highwater MUST originate from outside
candidate journals; CI uses fixtures. This does not atomically commit the
separate 649 journal, nor does it protect against concurrent filesystem
replacement or storage-layer rollback. Independent finality remains HOLD.
"""
import json
import sqlite3
import re
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from custody_branches651 import qualify_branches
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-652-one-use-recovery-admission-v1"

def checked_digest(value,label):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("652 "+label+" invalid")
    return value

class Admission652:
    def __init__(self,path,enrollment):
        self.path=Path(path)
        if self.path.is_symlink() or self.path.resolve()==enrollment.path.resolve():
            raise Hold("652 unsafe admission journal path")
        self.enrollment=enrollment
        self.identity=enrollment.identity
        self.operator=enrollment.operator
        self.endpoint=enrollment.endpoint
        self.keysha=H(pub_bytes(enrollment.public))
        self.checkpoint=enrollment.checkpoint
        self.external_tip=enrollment.tip
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),
                parent TEXT NOT NULL,identity TEXT NOT NULL,
                operator TEXT NOT NULL,endpoint TEXT NOT NULL,
                keysha TEXT NOT NULL,checkpoint TEXT NOT NULL,
                external_tip TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS admissions(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT NOT NULL UNIQUE,
                selected_path TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                predecessor TEXT NOT NULL,
                highwater TEXT NOT NULL,
                original BLOB NOT NULL,
                receipt_sha TEXT NOT NULL,
                admission_sha TEXT NOT NULL UNIQUE)""")
            want=(str(enrollment.path.resolve()),self.identity,
                  self.operator,self.endpoint,self.keysha,
                  self.checkpoint,self.external_tip)
            self.db.execute("BEGIN IMMEDIATE")
            saved=self.db.execute("""SELECT parent,identity,operator,endpoint,
                     keysha,checkpoint,external_tip FROM enrollment WHERE id=1""").fetchone()
            if saved is None:
                self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?,?,?,?)",want)
            elif saved!=want:
                raise Hold("652 original enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def audit(self):
        rows=self.db.execute("""SELECT id,token,selected_path,sequence,predecessor,
              highwater,original,receipt_sha,admission_sha
              FROM admissions ORDER BY id""").fetchall()
        seen=set()
        for i,row in enumerate(rows,1):
            n,token,path,seq,previous,tip,original,receiptsha,admissionsha=row
            if n!=i or token in seen or H(original)!=receiptsha or receiptsha!=tip:
                raise Hold("652 retained admission history tampered")
            payload={"domain":DOMAIN,"token":token,"path":path,"sequence":seq,
                     "predecessor":previous,"highwater":tip,
                     "receipt_sha":receiptsha,"enrollment_key":self.keysha}
            if H(raw(payload))!=admissionsha:
                raise Hold("652 retained admission binding tampered")
            try:record=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("652 original receipt unreadable") from exc
            if raw(record)!=original or not isinstance(record,dict):
                raise Hold("652 original receipt not canonical")
            seen.add(token)
        return len(rows)

    def admit(self,token,candidates,sequence,tip,predecessor,
              current_trusted_highwater):
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("652 one-use admission token invalid")
        if type(sequence) is not int or sequence<1:
            raise Hold("652 trusted sequence invalid")
        checked_digest(tip,"highwater")
        checked_digest(predecessor,"predecessor")
        if current_trusted_highwater!=tip:
            raise Hold("652 externally retained highwater mismatch")
        for p in candidates:
            q=Path(p)
            if q.resolve()==self.path.resolve():
                raise Hold("652 admission journal cannot be a candidate")
        # The signed history and selected bytes are verified first; no
        # change to the separate candidate database is attempted here.
        selected=qualify_branches(self.enrollment,candidates,sequence,tip,predecessor)
        original=selected["exact_receipt"]
        source=str(Path(selected["selected"]).resolve())
        receipt_sha=H(original)
        if receipt_sha!=tip:raise Hold("652 exact original receipt mismatch")
        payload={"domain":DOMAIN,"token":token,"path":source,
                 "sequence":sequence,"predecessor":predecessor,
                 "highwater":tip,"receipt_sha":receipt_sha,
                 "enrollment_key":self.keysha}
        admission_sha=H(raw(payload))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM admissions WHERE token=?",(token,)).fetchone():
                raise Hold("652 durable admission replay")
            # No candidate may be admitted twice, even under a fresh token.
            if self.db.execute("""SELECT 1 FROM admissions WHERE
                                 selected_path=? AND sequence=? AND highwater=?""",
                               (source,sequence,tip)).fetchone():
                raise Hold("652 same signed receipt already admitted")
            self.db.execute("""INSERT INTO admissions(
                 token,selected_path,sequence,predecessor,highwater,original,
                 receipt_sha,admission_sha) VALUES(?,?,?,?,?,?,?,?)""",
                 (token,source,sequence,predecessor,tip,original,receipt_sha,admission_sha))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        return {"status":"EXACT_ONE_USE_RECOVERY_ADMISSION",
                "admission_sha":admission_sha,"original_receipt_sha":receipt_sha,
                "sequence":sequence,"independent_finality":"HOLD"}

    def recover(self,token,independently_retained_admission_sha):
        if not isinstance(independently_retained_admission_sha,str):
            raise Hold("652 independently retained admission pin required")
        self.audit()
        row=self.db.execute("""SELECT admission_sha,original,highwater
                               FROM admissions WHERE token=?""",(token,)).fetchone()
        if row is None or row[0]!=independently_retained_admission_sha or H(row[1])!=row[2]:
            raise Hold("652 retained one-use admission recovery mismatch")
        return {"admission_sha":row[0],"exact_original":row[1],
                "independent_finality":"HOLD"}
