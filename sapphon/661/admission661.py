"""SAPPHON-661 one-use acknowledgement-branch selection.

The verified 660 checkpoint, original signed witness bytes and retained
predecessor are committed in one local SQLite WAL/FULL transaction. Caller
pins in CI are synthetic, not independent external custody. A checkpoint is
not accepted twice even under a fresh challenge.
"""
import json,sqlite3
from pathlib import Path
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from enrollment_freshness648 import NONCE,HASH
from selection660 import select_acknowledgment

DOMAIN="SAPPHON-661-acknowledgment-branch-admission-v1"

def digest(x):
    if not isinstance(x,str) or not HASH.fullmatch(x):
        raise Hold("661 trusted digest required")
    return x

class Admission661:
    def __init__(self,path,admission658):
        self.path=Path(path);self.parent=admission658
        if self.path.is_symlink() or self.path.resolve()==admission658.path.resolve():
            raise Hold("661 unsafe journal path")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
                id INTEGER PRIMARY KEY CHECK(id=1),
                parent_path TEXT NOT NULL,witness_sha TEXT NOT NULL,
                admission_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS selections(
                ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT UNIQUE NOT NULL,branch_path TEXT NOT NULL,
                sequence INTEGER NOT NULL,checkpoint TEXT UNIQUE NOT NULL,
                predecessor TEXT NOT NULL,ack_challenge TEXT NOT NULL,
                admission_commitment TEXT NOT NULL,
                witness_tip TEXT NOT NULL,original BLOB NOT NULL,
                original_sha TEXT NOT NULL,commitment TEXT UNIQUE NOT NULL)""")
            bound=(str(admission658.path.resolve()),admission658.witness_sha,
                   admission658.admission_sha)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT parent_path,witness_sha,admission_sha FROM binding WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO binding VALUES(1,?,?,?)",bound)
            elif old!=bound:raise Hold("661 original binding substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise

    def close(self):self.db.close()

    def audit(self):
        records=self.db.execute("""SELECT ordinal,token,branch_path,sequence,checkpoint,
          predecessor,ack_challenge,admission_commitment,witness_tip,
          original,original_sha,commitment FROM selections ORDER BY ordinal""").fetchall()
        for n,row in enumerate(records,1):
            (ordinal,token,path,seq,checkpoint,predecessor,challenge,
             admsha,witness,original,originalsha,commitment)=row
            if ordinal!=n or H(original)!=originalsha or originalsha!=witness:
                raise Hold("661 retained original witness bytes altered")
            try:obj=json.loads(original)
            except (TypeError,ValueError) as exc:raise Hold("661 original receipt malformed") from exc
            if raw(obj)!=original:raise Hold("661 noncanonical witness receipt")
            payload={"domain":DOMAIN,"token":token,"branch":path,
                     "sequence":seq,"checkpoint":checkpoint,
                     "predecessor":predecessor,"ack_challenge":challenge,
                     "admission_commitment":admsha,"witness_tip":witness,
                     "original_sha":originalsha,"witness_key":self.parent.witness_sha}
            if H(raw(payload))!=commitment:
                raise Hold("661 selected acknowledgment binding altered")
            tokenrow=self.parent.db.execute(
                "SELECT token FROM admitted WHERE commitment=?",(admsha,)).fetchone()
            if tokenrow is None:raise Hold("661 original admission no longer retained")
            self.parent.reconcile(tokenrow[0],admsha,witness,original)
        return len(records)

    def admit(self,token,candidates,sequence,checkpoint,predecessor,
              ack_challenge,admission_commitment,witness_tip,original):
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("661 one-use admission token required")
        for x in (checkpoint,predecessor,admission_commitment,witness_tip):digest(x)
        if any(Path(p).resolve()==self.path.resolve() for p in candidates):
            raise Hold("661 self selection denied")
        selected=select_acknowledgment(self.parent,candidates,sequence,checkpoint,
                     predecessor,ack_challenge,admission_commitment,witness_tip,original)
        branch=str(Path(selected["selected"]).resolve())
        payload={"domain":DOMAIN,"token":token,"branch":branch,
                 "sequence":sequence,"checkpoint":checkpoint,
                 "predecessor":predecessor,"ack_challenge":ack_challenge,
                 "admission_commitment":admission_commitment,"witness_tip":witness_tip,
                 "original_sha":H(original),"witness_key":self.parent.witness_sha}
        commitment=H(raw(payload))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM selections WHERE token=?",(token,)).fetchone():
                raise Hold("661 durable admission replay")
            if self.db.execute("SELECT 1 FROM selections WHERE checkpoint=?",(checkpoint,)).fetchone():
                raise Hold("661 acknowledgment checkpoint already consumed")
            self.db.execute("""INSERT INTO selections(token,branch_path,sequence,checkpoint,
                predecessor,ack_challenge,admission_commitment,witness_tip,
                original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (token,branch,sequence,checkpoint,predecessor,ack_challenge,
                 admission_commitment,witness_tip,original,H(original),commitment))
            self.db.execute("COMMIT")
            return {"status":"ONE_USE_ACKNOWLEDGMENT_BRANCH_ADMITTED",
                    "commitment":commitment,"checkpoint":checkpoint,
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,token,retained_commitment,expected_checkpoint):
        digest(retained_commitment);digest(expected_checkpoint)
        self.audit()
        row=self.db.execute("""SELECT commitment,checkpoint,original,branch_path
           FROM selections WHERE token=?""",(token,)).fetchone()
        if row is None or row[0]!=retained_commitment or row[1]!=expected_checkpoint:
            raise Hold("661 retained selection commitment mismatch")
        return {"status":"EXACT_SELECTED_ACKNOWLEDGMENT_READBACK",
                "commitment":row[0],"checkpoint":row[1],
                "original":row[2],"branch":row[3],
                "independent_finality":"HOLD"}
