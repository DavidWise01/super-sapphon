"""SAPPHON-667: one-use digest-linked receipt succession for recovered 666 commits.

The exact original signed witness bytes and the recovered SAPPHON-666
admission commitment are bound to each predecessor receipt highwater.
A caller-provided pin is required; fixture pins do not prove independent custody.
"""
import json,sqlite3
from pathlib import Path
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-667-recovered-admission-receipt-succession-v1"

def digest(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("667 trusted digest required")
    return value

class Receipts667:
    def __init__(self,path,parent666):
        self.path=Path(path);self.parent=parent666
        if self.path.is_symlink() or self.path.resolve()==parent666.path.resolve():
            raise Hold("667 unsafe receipt journal path")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 parent_path TEXT NOT NULL,witness_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS receipts(
                 sequence INTEGER PRIMARY KEY,
                 challenge TEXT NOT NULL UNIQUE,
                 admission_nonce TEXT NOT NULL UNIQUE,
                 admission_commitment TEXT NOT NULL UNIQUE,
                 acknowledgment_highwater TEXT NOT NULL UNIQUE,
                 original BLOB NOT NULL,
                 previous TEXT NOT NULL,
                 highwater TEXT NOT NULL UNIQUE)""")
            want=(str(parent666.path.resolve()),parent666.parent.parent.witness_sha)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT parent_path,witness_sha FROM binding WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO binding VALUES(1,?,?)",want)
            elif old!=want:raise Hold("667 parent witness enrollment changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise
    def close(self):self.db.close()
    def latest(self):
        rows=self.db.execute("""SELECT sequence,challenge,admission_nonce,
          admission_commitment,acknowledgment_highwater,original,previous,highwater
          FROM receipts ORDER BY sequence""").fetchall()
        previous=GENESIS
        for n,row in enumerate(rows,1):
            seq,challenge,nonce,commitment,ack,original,prior,tip=row
            if seq!=n or prior!=previous:raise Hold("667 retained receipt ancestry altered")
            try:obj=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("667 original bytes malformed") from exc
            if raw(obj)!=original:raise Hold("667 original signed bytes not canonical")
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_nonce":nonce,"admission_commitment":commitment,
                  "acknowledgment_highwater":ack,"original_sha":H(original),
                  "previous":prior,"witness_sha":self.parent.parent.parent.witness_sha}
            if H(raw(body))!=tip:raise Hold("667 retained receipt commitment altered")
            self.parent.reconcile(nonce,commitment,ack,original)
            previous=tip
        return len(rows),previous
    def consume(self,challenge,nonce,commitment,acknowledgment_highwater,
                exact_original,retained_previous):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("667 one-use challenge invalid")
        for x in (commitment,acknowledgment_highwater,retained_previous):digest(x)
        if not isinstance(exact_original,bytes):
            raise Hold("667 original signed bytes required")
        self.parent.reconcile(nonce,commitment,acknowledgment_highwater,exact_original)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n,previous=self.latest()
            if previous!=retained_previous:
                raise Hold("667 retained highwater predecessor mismatch")
            if self.db.execute("SELECT 1 FROM receipts WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("667 durable receipt challenge replay")
            if self.db.execute("""SELECT 1 FROM receipts WHERE admission_nonce=?
                OR admission_commitment=? OR acknowledgment_highwater=?""",
                (nonce,commitment,acknowledgment_highwater)).fetchone():
                raise Hold("667 recovered admission already acknowledged")
            seq=n+1
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_nonce":nonce,"admission_commitment":commitment,
                  "acknowledgment_highwater":acknowledgment_highwater,
                  "original_sha":H(exact_original),"previous":previous,
                  "witness_sha":self.parent.parent.parent.witness_sha}
            tip=H(raw(body))
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?)",
                            (seq,challenge,nonce,commitment,acknowledgment_highwater,
                             exact_original,previous,tip))
            self.db.execute("COMMIT")
            return {"status":"RECOVERED_ADMISSION_RECEIPT_CONSUMED",
                    "sequence":seq,"highwater":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,sequence,retained_highwater,challenge,admission_commitment):
        digest(retained_highwater);digest(admission_commitment)
        n,tip=self.latest()
        if type(sequence) is not int or sequence!=n or retained_highwater!=tip:
            raise Hold("667 retained recovery receipt highwater rollback")
        row=self.db.execute("""SELECT original,admission_commitment
                          FROM receipts WHERE sequence=? AND challenge=?""",
                          (sequence,challenge)).fetchone()
        if row is None or row[1]!=admission_commitment:
            raise Hold("667 original recovery receipt mismatch")
        return {"status":"EXACT_RECOVERY_RECEIPT_READBACK","original":row[0],
                "highwater":tip,"independent_finality":"HOLD"}
