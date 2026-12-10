"""SAPPHON-679: atomic one-use challenge consumption plus pinned succession.

Same SQLite transaction retains both pin and challenge. A caller-supplied
out-of-band expected tip is still essential; local fixtures do not establish
independent custody or power-loss survival.
"""
import os,re,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,hex64
from checkpoint676 import verify_checkpoint,GENESIS
from succession677 import Succession677,DOMAIN as PARENT_DOMAIN

DOMAIN="SAPPHON-679-one-use-signed-checkpoint-consumption-v1"
CHALLENGE=re.compile(r"[A-Za-z0-9_-]{16,128}")

class Consumption679(Succession677):
    def __init__(self,path):
        super().__init__(path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS consumptions(
            challenge TEXT PRIMARY KEY,
            seq INTEGER UNIQUE NOT NULL,
            checkpoint_digest TEXT UNIQUE NOT NULL,
            predecessor TEXT NOT NULL,
            prior_tip TEXT NOT NULL,
            resulting_tip TEXT UNIQUE NOT NULL,
            consumption_sha TEXT NOT NULL,
            FOREIGN KEY(seq) REFERENCES pins(seq))""")
    def audit(self,expected_tip=None):
        current=super().audit(expected_tip)
        rows=self.db.execute("""SELECT challenge,seq,checkpoint_digest,predecessor,
               prior_tip,resulting_tip,consumption_sha
               FROM consumptions ORDER BY seq""").fetchall()
        pins=self.db.execute("""SELECT seq,predecessor,checkpoint_digest,tip
               FROM pins ORDER BY seq""").fetchall()
        if len(rows)!=len(pins):
            raise Hold("679 pin/consumption cardinality mismatch")
        for i,(consumed,pinned) in enumerate(zip(rows,pins),1):
            challenge,seq,digest,previous,prior_tip,tip,commitment=consumed
            pin_seq,pin_previous,pin_digest,pin_tip=pinned
            if not isinstance(challenge,str) or CHALLENGE.fullmatch(challenge) is None:
                raise Hold("679 malformed retained challenge")
            if seq!=i or (seq,previous,digest,tip)!=(pin_seq,pin_previous,pin_digest,pin_tip):
                raise Hold("679 challenge and pin history divergence")
            if prior_tip!=previous:
                raise Hold("679 predecessor chain mismatch")
            body={"domain":DOMAIN,"challenge":challenge,"sequence":seq,
                  "checkpoint_digest":digest,"predecessor":previous,
                  "resulting_tip":tip}
            if H(raw(body))!=commitment:
                raise Hold("679 consumption commitment altered")
        return current
    def recover(self,challenge,expected_tip,expected_digest,expected_original_sha):
        """Read-only recovery; never consumes a second challenge."""
        for value in (expected_tip,expected_digest,expected_original_sha):hex64(value)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            row=self.db.execute("""SELECT c.seq,c.checkpoint_digest,p.original_sha,
                     c.resulting_tip FROM consumptions c JOIN pins p ON p.seq=c.seq
                     WHERE c.challenge=?""",(challenge,)).fetchone()
            if row is None or (row[1],row[2],row[3])!=(expected_digest,expected_original_sha,expected_tip):
                raise Hold("679 exact committed original or challenge absent/mismatch")
            self.db.execute("COMMIT")
            return {"status":"EXACT_COMMITTED_CHALLENGE_RECOVERY",
                    "sequence":row[0],"tip":row[3],
                    "checkpoint_digest":row[1],"original_sha":row[2],
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def admit_once(self,challenge,path,pin,checkpoint_path,trusted_public,
                   trusted_digest,expected_tip,expected_sequence,expected_previous,
                   interrupt=None):
        if not isinstance(challenge,str) or CHALLENGE.fullmatch(challenge) is None:
            raise Hold("679 invalid challenge")
        for v in (trusted_digest,expected_tip,expected_previous):hex64(v)
        if type(expected_sequence) is not int or expected_sequence<1:
            raise Hold("679 invalid sequence")
        if self.path.resolve() in (Path(path).resolve(),Path(checkpoint_path).resolve()):
            raise Hold("679 journal self-selection denied")
        verified=verify_checkpoint(path,pin,checkpoint_path,trusted_public,
                                  trusted_digest,expected_sequence,expected_previous)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            if self.db.execute("SELECT 1 FROM consumptions WHERE challenge=?",
                               (challenge,)).fetchone():
                raise Hold("679 durable one-use challenge replay")
            if current["sequence"]+1!=expected_sequence:
                raise Hold("679 stale or skipped sequence")
            if current["tip"]!=expected_previous:
                raise Hold("679 competing predecessor rejected")
            if self.db.execute("SELECT 1 FROM consumptions WHERE checkpoint_digest=?",
                               (trusted_digest,)).fetchone():
                raise Hold("679 checkpoint already consumed")
            original=verified["original_sha"]
            pinbody={"domain":PARENT_DOMAIN,"sequence":expected_sequence,
                     "predecessor":expected_previous,
                     "checkpoint_digest":trusted_digest,"original_sha":original,
                     "commitment":verified["commitment"],
                     "witness_sha":pin["witness_sha"]}
            tip=H(raw(pinbody))
            consumptionbody={"domain":DOMAIN,"challenge":challenge,
                "sequence":expected_sequence,"checkpoint_digest":trusted_digest,
                "predecessor":expected_previous,"resulting_tip":tip}
            self.db.execute("INSERT INTO pins VALUES(?,?,?,?,?,?,?)",
                (expected_sequence,expected_previous,trusted_digest,original,
                 verified["commitment"],pin["witness_sha"],tip))
            self.db.execute("INSERT INTO consumptions VALUES(?,?,?,?,?,?,?)",
                (challenge,expected_sequence,trusted_digest,expected_previous,
                 current["tip"],tip,H(raw(consumptionbody))))
            if interrupt=="before_commit" and os.environ.get("SAPPHON679_CI_EXIT")=="1":
                os._exit(83)
            self.db.execute("COMMIT")
            if interrupt=="after_commit" and os.environ.get("SAPPHON679_CI_EXIT")=="1":
                os._exit(84)
            return {"status":"ONE_USE_CHECKPOINT_CONSUMED","sequence":expected_sequence,
                    "tip":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
