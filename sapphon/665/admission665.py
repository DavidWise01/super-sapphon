"""SAPPHON-665: one-use admission of an exact 664 recovery-acknowledgment branch.

A separate WAL/FULL journal retains the full original signed receipt and the
exact pinned 663 tip, predecessor, admission identity, and unique challenge.
All historical rows are re-audited against the original SAPPHON-662 admission.
The pin's external provenance and independent custody are NOT verified here.
"""
import json,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE
from selection664 import select_recovery_ack,sha

DOMAIN="SAPPHON-665-once-recovery-acknowledgment-selection-v1"

class Admission665:
    def __init__(self,path,parent662):
        self.path=Path(path);self.parent=parent662
        if self.path.is_symlink() or self.path.resolve()==parent662.path.resolve():
            raise Hold("665 unsafe ledger path")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 parent_path TEXT NOT NULL,witness_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS selected(
                 ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
                 nonce TEXT NOT NULL UNIQUE,
                 branch_path TEXT NOT NULL,
                 sequence INTEGER NOT NULL,
                 highwater TEXT NOT NULL UNIQUE,
                 predecessor TEXT NOT NULL,
                 challenge TEXT NOT NULL,
                 admission_token TEXT NOT NULL,
                 admission_commitment TEXT NOT NULL,
                 acknowledgment_checkpoint TEXT NOT NULL,
                 original BLOB NOT NULL,
                 original_sha TEXT NOT NULL,
                 commitment TEXT NOT NULL UNIQUE)""")
            wanted=(str(parent662.path.resolve()),parent662.parent.witness_sha)
            self.db.execute("BEGIN IMMEDIATE")
            prior=self.db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
            if prior is None:self.db.execute("INSERT INTO binding VALUES(1,?,?)",wanted)
            elif prior!=wanted:raise Hold("665 enrolled parent changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise
    def close(self):self.db.close()
    def audit(self):
        rows=self.db.execute("""SELECT ordinal,nonce,branch_path,sequence,highwater,
             predecessor,challenge,admission_token,admission_commitment,
             acknowledgment_checkpoint,original,original_sha,commitment
             FROM selected ORDER BY ordinal""").fetchall()
        for number,row in enumerate(rows,1):
            (ordinal,nonce,path,seq,tip,previous,challenge,token,adm,
             checkpoint,original,original_sha,commitment)=row
            if ordinal!=number or H(original)!=original_sha:
                raise Hold("665 original signed receipt or ordinal altered")
            try:decoded=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("665 original signed receipt malformed") from exc
            if raw(decoded)!=original:raise Hold("665 original bytes no longer canonical")
            body={"domain":DOMAIN,"nonce":nonce,"branch":path,
                  "sequence":seq,"highwater":tip,"predecessor":previous,
                  "challenge":challenge,"admission_token":token,
                  "admission_commitment":adm,"acknowledgment_checkpoint":checkpoint,
                  "original_sha":original_sha,"witness_sha":self.parent.parent.witness_sha}
            if H(raw(body))!=commitment:raise Hold("665 retained selection altered")
            self.parent.reconcile(token,adm,checkpoint,original)
        return len(rows)
    def admit(self,nonce,candidates,seq,highwater,previous,
              challenge,token,admission_commitment,acknowledgment_checkpoint,original):
        if not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
            raise Hold("665 one-use nonce invalid")
        for v in (highwater,previous,admission_commitment,acknowledgment_checkpoint):sha(v)
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("665 cannot select own journal")
        chosen=select_recovery_ack(self.parent,candidates,seq,highwater,previous,
                 challenge,token,admission_commitment,acknowledgment_checkpoint,original)
        path=str(Path(chosen["selected"]).resolve())
        body={"domain":DOMAIN,"nonce":nonce,"branch":path,"sequence":seq,
              "highwater":highwater,"predecessor":previous,"challenge":challenge,
              "admission_token":token,"admission_commitment":admission_commitment,
              "acknowledgment_checkpoint":acknowledgment_checkpoint,
              "original_sha":H(original),"witness_sha":self.parent.parent.witness_sha}
        commitment=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM selected WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("665 one-use nonce replay")
            if self.db.execute("SELECT 1 FROM selected WHERE highwater=?",(highwater,)).fetchone():
                raise Hold("665 highwater already consumed")
            self.db.execute("""INSERT INTO selected(nonce,branch_path,sequence,
                  highwater,predecessor,challenge,admission_token,
                  admission_commitment,acknowledgment_checkpoint,
                  original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (nonce,path,seq,highwater,previous,challenge,token,
                   admission_commitment,acknowledgment_checkpoint,
                   original,H(original),commitment))
            self.db.execute("COMMIT")
            return {"status":"ONE_USE_RECOVERY_ACK_BRANCH_COMMITTED",
                    "commitment":commitment,"highwater":highwater,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,nonce,retained_commitment,retained_highwater,exact_original):
        sha(retained_commitment);sha(retained_highwater)
        if not isinstance(exact_original,bytes):
            raise Hold("665 original signed receipt required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            row=self.db.execute("""SELECT commitment,highwater,original,branch_path
                        FROM selected WHERE nonce=?""",(nonce,)).fetchone()
            if row is None or row[:3]!=(retained_commitment,retained_highwater,exact_original):
                raise Hold("665 retained signed branch commitment mismatch")
            self.db.execute("COMMIT")
            return {"status":"EXACT_RECOVERY_ACK_BRANCH_READBACK",
                    "commitment":row[0],"highwater":row[1],
                    "original":row[2],"branch":row[3],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
