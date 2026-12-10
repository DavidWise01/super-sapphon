"""SAPPHON-677: one-use sequential checkpoint pin admissions.

The local SQLite ledger is a second local storage domain, NOT an external
custodian. Verify against a trusted expected tip retained outside this ledger.
"""
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,hex64
from checkpoint676 import verify_checkpoint,GENESIS

DOMAIN="SAPPHON-677-persistent-checkpoint-succession-v1"

class Succession677:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("677 unsafe journal symlink")
        self.db=sqlite3.connect(str(self.path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS pins(
                seq INTEGER PRIMARY KEY, predecessor TEXT NOT NULL,
                checkpoint_digest TEXT NOT NULL UNIQUE,
                original_sha TEXT NOT NULL, commitment TEXT NOT NULL,
                witness_sha TEXT NOT NULL, tip TEXT NOT NULL UNIQUE)""")
        except BaseException:self.db.close();raise
    def close(self):self.db.close()
    def audit(self,expected_tip=None):
        rows=self.db.execute("""SELECT seq,predecessor,checkpoint_digest,
            original_sha,commitment,witness_sha,tip FROM pins ORDER BY seq""").fetchall()
        last=GENESIS
        for expected,row in enumerate(rows,1):
            seq,previous,digest,original,commitment,witness,tip=row
            if type(seq) is not int or seq!=expected or previous!=last:
                raise Hold("677 historical predecessor rollback")
            for value in (previous,digest,original,commitment,witness,tip):hex64(value)
            body={"domain":DOMAIN,"sequence":seq,"predecessor":previous,
                  "checkpoint_digest":digest,"original_sha":original,
                  "commitment":commitment,"witness_sha":witness}
            if H(raw(body))!=tip:raise Hold("677 retained history altered")
            last=tip
        if expected_tip is not None and last!=hex64(expected_tip):
            raise Hold("677 externally expected tip mismatch")
        return {"sequence":len(rows),"tip":last}
    def admit(self,path,pin,checkpoint_path,trusted_public,trusted_digest,
              expected_tip,expected_sequence,expected_previous):
        hex64(trusted_digest);hex64(expected_tip);hex64(expected_previous)
        if type(expected_sequence) is not int or expected_sequence<1:
            raise Hold("677 invalid expected sequence")
        if self.path.resolve() in (Path(path).resolve(),Path(checkpoint_path).resolve()):
            raise Hold("677 cannot admit itself")
        # Validate the signed pin before entering the local admission transaction.
        verified=verify_checkpoint(path,pin,checkpoint_path,trusted_public,
                    trusted_digest,expected_sequence,expected_previous)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            if current["sequence"]+1!=expected_sequence:
                raise Hold("677 duplicate, stale or skipped checkpoint sequence")
            if current["tip"]!=expected_previous:
                raise Hold("677 competing predecessor rejected")
            original=verified["original_sha"]
            body={"domain":DOMAIN,"sequence":expected_sequence,
                  "predecessor":expected_previous,
                  "checkpoint_digest":trusted_digest,"original_sha":original,
                  "commitment":verified["commitment"],
                  "witness_sha":pin["witness_sha"]}
            tip=H(raw(body))
            self.db.execute("INSERT INTO pins VALUES(?,?,?,?,?,?,?)",
                (expected_sequence,expected_previous,trusted_digest,original,
                 verified["commitment"],pin["witness_sha"],tip))
            self.db.execute("COMMIT")
            return {"status":"LOCAL_PIN_SUCCEEDED","sequence":expected_sequence,
                    "tip":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
