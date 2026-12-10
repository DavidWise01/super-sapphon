"""SAPPHON-663: retained one-use recovery acknowledgement succession.

All entries bind exact SAPPHON-662 original signed witness bytes, the
corresponding admission commitment, and the previous 663 digest. Local
fixture highwater != independent custody or actual power-loss durability.
"""
import json,sqlite3
from pathlib import Path
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-663-recovered-admission-acknowledgment-v1"

def checked(x):
    if not isinstance(x,str) or not HASH.fullmatch(x):
        raise Hold("663 authenticated digest required")
    return x

class Acknowledgments663:
    def __init__(self,path,parent662):
        self.path=Path(path);self.parent=parent662
        if self.path.is_symlink() or self.path.resolve()==parent662.path.resolve():
            raise Hold("663 unsafe ledger path")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding (
                id INTEGER PRIMARY KEY CHECK(id=1),
                parent_path TEXT NOT NULL, witness_sha TEXT NOT NULL,
                admission_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS records (
                sequence INTEGER PRIMARY KEY,
                challenge TEXT UNIQUE NOT NULL,
                admission_token TEXT UNIQUE NOT NULL,
                admission_commitment TEXT UNIQUE NOT NULL,
                acknowledgment_checkpoint TEXT UNIQUE NOT NULL,
                original BLOB NOT NULL,
                predecessor TEXT NOT NULL,
                highwater TEXT UNIQUE NOT NULL)""")
            want=(str(parent662.path.resolve()),parent662.parent.witness_sha,
                  parent662.parent.admission_sha)
            self.db.execute("BEGIN IMMEDIATE")
            existing=self.db.execute(
                "SELECT parent_path,witness_sha,admission_sha FROM binding WHERE id=1").fetchone()
            if existing is None:self.db.execute("INSERT INTO binding VALUES(1,?,?,?)",want)
            elif existing!=want:raise Hold("663 original admission binding changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise
    def close(self):self.db.close()
    def latest(self):
        records=self.db.execute("""SELECT sequence,challenge,admission_token,
            admission_commitment,acknowledgment_checkpoint,original,
            predecessor,highwater FROM records ORDER BY sequence""").fetchall()
        previous=GENESIS
        for expected,row in enumerate(records,1):
            seq,challenge,token,commitment,checkpoint,original,prior,tip=row
            if seq!=expected or prior!=previous:
                raise Hold("663 historical sequence or predecessor altered")
            try:obj=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("663 original signed bytes malformed") from exc
            if raw(obj)!=original:
                raise Hold("663 original signed bytes not canonical")
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_token":token,"admission_commitment":commitment,
                  "acknowledgment_checkpoint":checkpoint,"original_sha":H(original),
                  "predecessor":prior,"witness_key":self.parent.parent.witness_sha}
            if H(raw(body))!=tip:
                raise Hold("663 historical acknowledgment highwater changed")
            self.parent.reconcile(token,commitment,checkpoint,original)
            previous=tip
        return len(records),previous
    def consume(self,challenge,token,commitment,checkpoint,original,retained_previous):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("663 one-use challenge invalid")
        for x in (commitment,checkpoint,retained_previous):checked(x)
        if not isinstance(original,bytes):raise Hold("663 original bytes required")
        self.parent.reconcile(token,commitment,checkpoint,original)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n,previous=self.latest()
            if previous!=retained_previous:
                raise Hold("663 retained historical highwater mismatch")
            if self.db.execute("SELECT 1 FROM records WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("663 durable acknowledgment challenge replay")
            if self.db.execute("""SELECT 1 FROM records WHERE
                    admission_token=? OR admission_commitment=? OR acknowledgment_checkpoint=?""",
                    (token,commitment,checkpoint)).fetchone():
                raise Hold("663 original admission already acknowledged")
            seq=n+1
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_token":token,"admission_commitment":commitment,
                  "acknowledgment_checkpoint":checkpoint,"original_sha":H(original),
                  "predecessor":previous,"witness_key":self.parent.parent.witness_sha}
            tip=H(raw(body))
            self.db.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?,?)",
                            (seq,challenge,token,commitment,checkpoint,original,previous,tip))
            self.db.execute("COMMIT")
            return {"status":"RECOVERY_ACKNOWLEDGED_ONCE","sequence":seq,
                    "highwater":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,sequence,retained_highwater,challenge,admission_commitment):
        checked(retained_highwater);checked(admission_commitment)
        n,tip=self.latest()
        if type(sequence) is not int or n!=sequence or tip!=retained_highwater:
            raise Hold("663 retained acknowledgment highwater rollback")
        row=self.db.execute("""SELECT original,admission_commitment FROM records
                 WHERE challenge=? AND sequence=?""",(challenge,sequence)).fetchone()
        if row is None or row[1]!=admission_commitment:
            raise Hold("663 acknowledged original mismatch")
        return {"status":"EXACT_RECOVERY_ACKNOWLEDGMENT_READBACK",
                "original":row[0],"highwater":tip,"independent_finality":"HOLD"}
