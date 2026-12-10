"""SAPPHON-659: durable digest-linked acknowledgment succession.

Every acknowledgment contains an EXACT original signed 655 checkpoint
previously committed in 658 and binds the retained 658 admission commitment
to the last 659 highwater and a unique one-use challenge. Reopening checks
each original against 658 and validates the entire 659 historical chain.
Test pins are locally supplied; no external custody has been established.
"""
import json,sqlite3
from pathlib import Path
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-659-witness-admission-acknowledgment-v1"

def checkhash(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("659 retained digest required")
    return value

class Acknowledgments659:
    def __init__(self,path,admission658):
        self.path=Path(path);self.parent=admission658
        if self.path.is_symlink() or self.path.resolve()==admission658.path.resolve():
            raise Hold("659 unsafe acknowledgment path")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
               id INTEGER PRIMARY KEY CHECK(id=1),
               parent_path TEXT NOT NULL, witness_sha TEXT NOT NULL,
               admission_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS acknowledgments(
               sequence INTEGER PRIMARY KEY,
               challenge TEXT UNIQUE NOT NULL,
               admission_token TEXT UNIQUE NOT NULL,
               admission_commitment TEXT UNIQUE NOT NULL,
               witness_tip TEXT UNIQUE NOT NULL,
               original BLOB NOT NULL,
               previous TEXT NOT NULL,
               digest TEXT UNIQUE NOT NULL)""")
            want=(str(admission658.path.resolve()),admission658.witness_sha,
                  admission658.admission_sha)
            self.db.execute("BEGIN IMMEDIATE")
            existing=self.db.execute("SELECT parent_path,witness_sha,admission_sha FROM binding WHERE id=1").fetchone()
            if existing is None:self.db.execute("INSERT INTO binding VALUES(1,?,?,?)",want)
            elif existing!=want:raise Hold("659 acknowledgment parent enrollment changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        rows=self.db.execute("""SELECT sequence,challenge,admission_token,
               admission_commitment,witness_tip,original,previous,digest
               FROM acknowledgments ORDER BY sequence""").fetchall()
        previous=GENESIS
        for index,row in enumerate(rows,1):
            seq,challenge,token,commitment,tip,original,prior,digest=row
            if seq!=index or prior!=previous or H(original)!=tip:
                raise Hold("659 historical acknowledgment gap or alteration")
            try:parsed=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("659 historical signed bytes malformed") from exc
            if raw(parsed)!=original:
                raise Hold("659 historical original receipt noncanonical")
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_token":token,"admission_commitment":commitment,
                  "witness_tip":tip,"original_sha":H(original),"previous":prior,
                  "parent_witness_sha":self.parent.witness_sha}
            if H(raw(body))!=digest:
                raise Hold("659 historical acknowledgment digest altered")
            self.parent.reconcile(token,commitment,tip,original)
            previous=digest
        return len(rows),previous

    def consume(self,challenge,admission_token,admission_commitment,
                witness_tip,exact_original,retained_predecessor):
        if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
            raise Hold("659 one-use challenge invalid")
        for value in (admission_commitment,witness_tip,retained_predecessor):checkhash(value)
        if not isinstance(exact_original,bytes) or H(exact_original)!=witness_tip:
            raise Hold("659 original signed witness bytes mismatch")
        self.parent.reconcile(admission_token,admission_commitment,witness_tip,exact_original)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n,previous=self.latest()
            if previous!=retained_predecessor:
                raise Hold("659 externally retained acknowledgment predecessor mismatch")
            if self.db.execute("SELECT 1 FROM acknowledgments WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("659 durable acknowledgment challenge replay")
            if self.db.execute("""SELECT 1 FROM acknowledgments
                WHERE admission_token=? OR admission_commitment=? OR witness_tip=?""",
                (admission_token,admission_commitment,witness_tip)).fetchone():
                raise Hold("659 original witness admission already acknowledged")
            seq=n+1
            body={"domain":DOMAIN,"sequence":seq,"challenge":challenge,
                  "admission_token":admission_token,"admission_commitment":admission_commitment,
                  "witness_tip":witness_tip,"original_sha":H(exact_original),
                  "previous":previous,"parent_witness_sha":self.parent.witness_sha}
            digest=H(raw(body))
            self.db.execute("INSERT INTO acknowledgments VALUES(?,?,?,?,?,?,?,?)",
                 (seq,challenge,admission_token,admission_commitment,
                  witness_tip,exact_original,previous,digest))
            self.db.execute("COMMIT")
            return {"sequence":seq,"highwater":digest,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,retained_sequence,retained_tip,challenge,admission_commitment):
        checkhash(retained_tip);checkhash(admission_commitment)
        seq,tip=self.latest()
        if type(retained_sequence) is not int or seq!=retained_sequence or tip!=retained_tip:
            raise Hold("659 current retained acknowledgment highwater mismatch")
        row=self.db.execute("""SELECT original,admission_commitment,witness_tip
            FROM acknowledgments WHERE challenge=? AND sequence=?""",
            (challenge,retained_sequence)).fetchone()
        if row is None or row[1]!=admission_commitment or H(row[0])!=row[2]:
            raise Hold("659 exact acknowledgment readback mismatch")
        return {"status":"EXACT_ACKNOWLEDGMENT_RECOVERED","original":row[0],
                "sequence":seq,"highwater":tip,"independent_finality":"HOLD"}
