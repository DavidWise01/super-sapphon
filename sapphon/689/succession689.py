"""SAPPHON-689 — durable one-use signed-witness checkpoint succession.

Locally persisted SQLite WAL registry with caller-pinned predecessor.
The signing key, checkpoint and registry are CI-local fixtures; no external
custody or power-loss finality is asserted.
"""
import re,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,hex64,raw
from checkpoint676 import GENESIS
from checkpoint688 import verify as verify688

DOMAIN="SAPPHON-689-signed-checkpoint-succession-v1"
NONCE=re.compile(r"[A-Za-z0-9_-]{16,128}")

class CheckpointSuccession689:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("689 registry symlink forbidden")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS admissions(
                 ordinal INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                 predecessor TEXT NOT NULL, checkpoint_sha TEXT UNIQUE NOT NULL,
                 observed_tip TEXT UNIQUE NOT NULL,
                 source_sequence INTEGER UNIQUE NOT NULL,
                 commitment TEXT UNIQUE NOT NULL)""")
        except BaseException:
            self.db.close();raise
    def close(self):self.db.close()
    def audit(self,expected_tip=None):
        rows=self.db.execute("""SELECT ordinal,nonce,predecessor,checkpoint_sha,
                observed_tip,source_sequence,commitment
                FROM admissions ORDER BY ordinal""").fetchall()
        prior=GENESIS
        for index,row in enumerate(rows,1):
            ordinal,nonce,previous,checkpoint,observed,source_seq,commitment=row
            if (ordinal,source_seq)!=(index,index) or previous!=prior:
                raise Hold("689 predecessor or sequence rollback")
            if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
                raise Hold("689 retained nonce malformed")
            for value in (previous,checkpoint,observed,commitment):hex64(value)
            body={"domain":DOMAIN,"ordinal":ordinal,"nonce":nonce,
                  "predecessor":previous,"checkpoint_sha":checkpoint,
                  "observed_tip":observed,"source_sequence":source_seq}
            if H(raw(body))!=commitment:
                raise Hold("689 retained history commitment altered")
            prior=commitment
        if expected_tip is not None and prior!=hex64(expected_tip):
            raise Hold("689 retained highwater rollback")
        return {"count":len(rows),"tip":prior}
    def admit(self,checkpoint_request,nonce,expected_tip):
        if not isinstance(nonce,str) or NONCE.fullmatch(nonce) is None:
            raise Hold("689 malformed one-use challenge")
        hex64(expected_tip)
        witness=checkpoint_request["witness_request"]
        if self.path.resolve() in (
            Path(checkpoint_request["checkpoint_path"]).resolve(),
            Path(witness["registry"]).resolve()):
            raise Hold("689 registry cannot be source or checkpoint")
        verified=verify688(checkpoint_request)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            if self.db.execute("SELECT 1 FROM admissions WHERE nonce=?",
                               (nonce,)).fetchone():
                raise Hold("689 durable challenge replay")
            if self.db.execute("SELECT 1 FROM admissions WHERE checkpoint_sha=?",
                               (verified["checkpoint_sha"],)).fetchone():
                raise Hold("689 signed checkpoint already admitted")
            if verified["sequence"]!=current["count"]+1:
                raise Hold("689 stale or skipped checkpoint sequence")
            ordinal=current["count"]+1
            body={"domain":DOMAIN,"ordinal":ordinal,"nonce":nonce,
                  "predecessor":current["tip"],
                  "checkpoint_sha":verified["checkpoint_sha"],
                  "observed_tip":verified["registry_tip"],
                  "source_sequence":verified["sequence"]}
            commitment=H(raw(body))
            self.db.execute("INSERT INTO admissions VALUES(?,?,?,?,?,?,?)",
                    (ordinal,nonce,current["tip"],verified["checkpoint_sha"],
                     verified["registry_tip"],verified["sequence"],commitment))
            self.db.execute("COMMIT")
            return {"status":"LOCAL_SIGNED_WITNESS_CHECKPOINT_ADMITTED",
                    "sequence":ordinal,"tip":commitment,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
