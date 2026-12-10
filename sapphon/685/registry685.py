"""SAPPHON-685: persistent one-use highwater witness observation registry.

A separate local SQLite journal remembers read-only SAPPHON-684 observations.
Trusted predecessor tips come from the caller; this is not external custody.
"""
import re,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,hex64
from checkpoint676 import GENESIS
from witness684 import verify as verify684

DOMAIN="SAPPHON-685-persistent-witness-observation-v1"
NONCE=re.compile(r"[A-Za-z0-9_-]{16,128}")

class WitnessRegistry685:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("685 unsafe registry symlink")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS observations(
                ordinal INTEGER PRIMARY KEY,
                nonce TEXT UNIQUE NOT NULL,
                predecessor TEXT NOT NULL,
                observed_highwater TEXT UNIQUE NOT NULL,
                anchor_sha TEXT UNIQUE NOT NULL,
                receipt_sequence INTEGER UNIQUE NOT NULL,
                commitment TEXT NOT NULL UNIQUE)""")
        except BaseException:
            self.db.close();raise
    def close(self):self.db.close()
    def audit(self,expected_tip=None):
        rows=self.db.execute("""SELECT ordinal,nonce,predecessor,
             observed_highwater,anchor_sha,receipt_sequence,commitment
             FROM observations ORDER BY ordinal""").fetchall()
        prior=GENESIS
        for i,(ordinal,nonce,previous,highwater,anchor,sequence,commitment) in enumerate(rows,1):
            if ordinal!=i or previous!=prior or sequence!=i:
                raise Hold("685 retained predecessor or sequence altered")
            if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
                raise Hold("685 malformed retained nonce")
            for v in (previous,highwater,anchor,commitment):hex64(v)
            body={"domain":DOMAIN,"ordinal":ordinal,"nonce":nonce,
                  "predecessor":previous,"observed_highwater":highwater,
                  "anchor_sha":anchor,"receipt_sequence":sequence}
            if H(raw(body))!=commitment:raise Hold("685 retained observation commitment altered")
            prior=commitment
        if expected_tip is not None and prior!=hex64(expected_tip):
            raise Hold("685 trusted registry highwater mismatch")
        return {"count":len(rows),"tip":prior}
    def observe(self,request,nonce,expected_tip):
        if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
            raise Hold("685 invalid one-use nonce")
        hex64(expected_tip)
        if self.path.resolve()==Path(request["journal"]).resolve():
            raise Hold("685 witness registry must differ from source")
        observed=verify684(request)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            if self.db.execute("SELECT 1 FROM observations WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("685 durable observation nonce replay")
            if self.db.execute("SELECT 1 FROM observations WHERE observed_highwater=?",
                               (observed["tip"],)).fetchone():
                raise Hold("685 witness highwater already observed")
            if current["count"]+1!=observed["sequence"]:
                raise Hold("685 stale or skipped witness sequence")
            ordinal=current["count"]+1
            body={"domain":DOMAIN,"ordinal":ordinal,"nonce":nonce,
                  "predecessor":current["tip"],"observed_highwater":observed["tip"],
                  "anchor_sha":observed["anchor_sha"],"receipt_sequence":observed["sequence"]}
            commitment=H(raw(body))
            self.db.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?)",
                (ordinal,nonce,current["tip"],observed["tip"],
                 observed["anchor_sha"],observed["sequence"],commitment))
            self.db.execute("COMMIT")
            return {"status":"PERSISTENT_LOCAL_WITNESS_OBSERVATION",
                    "sequence":ordinal,"tip":commitment,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
