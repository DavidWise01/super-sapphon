"""SAPPHON-657: one-use selected witness checkpoint admission.

A 656-signed branch selection is retained in a separate WAL/FULL SQLite
journal. Caller-supplied highwater must be authenticated out of band.
The exact original signed bytes and branch identity are committed together.
Cross-database transactions, physical power loss, remote independent
custody and concurrent candidate replacement are NOT established.
"""
import json,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from enrollment_freshness648 import NONCE,HASH
from selection656 import select_branch

DOMAIN="SAPPHON-657-one-use-witness-selection-v1"

def checked(v):
    if not isinstance(v,str) or not HASH.fullmatch(v):
        raise Hold("657 retained authenticated digest required")
    return v

class Admission657:
    def __init__(self,path,parent654,witness_public,admission_sha):
        self.path=Path(path)
        self.parent=parent654
        self.public=witness_public
        self.admission_sha=checked(admission_sha)
        self.witness_sha=H(pub_bytes(witness_public))
        if self.path.is_symlink() or self.path.resolve()==parent654.path.resolve():
            raise Hold("657 unsafe admission ledger path")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding(
                 id INTEGER PRIMARY KEY CHECK(id=1),parent_path TEXT NOT NULL,
                 witness_sha TEXT NOT NULL,admission_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS admitted(
                 ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
                 token TEXT NOT NULL UNIQUE,branch_path TEXT NOT NULL,
                 sequence INTEGER NOT NULL,tip TEXT NOT NULL UNIQUE,
                 predecessor TEXT NOT NULL,source_654_tip TEXT NOT NULL,
                 original BLOB NOT NULL,original_sha TEXT NOT NULL,
                 commitment TEXT NOT NULL UNIQUE)""")
            want=(str(parent654.path.resolve()),self.witness_sha,self.admission_sha)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT parent_path,witness_sha,admission_sha FROM binding WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO binding VALUES(1,?,?,?)",want)
            elif old!=want:raise Hold("657 original enrolled witness changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise
    def close(self):self.db.close()
    def audit(self):
        rows=self.db.execute("""SELECT ordinal,token,branch_path,sequence,tip,
              predecessor,source_654_tip,original,original_sha,commitment
              FROM admitted ORDER BY ordinal""").fetchall()
        for expected,row in enumerate(rows,1):
            ordinal,token,path,seq,tip,previous,source,original,originalsha,comm=row
            if ordinal!=expected or H(original)!=originalsha or originalsha!=tip:
                raise Hold("657 retained original witness receipt altered")
            try:obj=json.loads(original)
            except (TypeError,ValueError) as exc:raise Hold("657 witness bytes malformed") from exc
            if raw(obj)!=original:
                raise Hold("657 noncanonical signed original")
            body={"domain":DOMAIN,"token":token,"path":path,"sequence":seq,
                  "tip":tip,"predecessor":previous,"source_654_tip":source,
                  "original_sha":originalsha,"witness_sha":self.witness_sha,
                  "admission_sha":self.admission_sha}
            if H(raw(body))!=comm:
                raise Hold("657 committed witness binding altered")
        return len(rows)
    def admit(self,token,candidates,sequence,tip,predecessor,retained_654_tip):
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("657 one-use selection challenge invalid")
        for value in (tip,predecessor,retained_654_tip):checked(value)
        if type(sequence) is not int or sequence<1:
            raise Hold("657 sequence invalid")
        for path in candidates:
            if Path(path).resolve()==self.path.resolve():
                raise Hold("657 self-admission candidate denied")
        chosen=select_branch(self.parent,self.public,self.admission_sha,
                             candidates,sequence,tip,predecessor,retained_654_tip)
        original=chosen["original"]
        path=str(Path(chosen["selected"]).resolve())
        original_sha=H(original)
        if original_sha!=tip:raise Hold("657 signed original hash mismatch")
        body={"domain":DOMAIN,"token":token,"path":path,"sequence":sequence,
              "tip":tip,"predecessor":predecessor,"source_654_tip":retained_654_tip,
              "original_sha":original_sha,"witness_sha":self.witness_sha,
              "admission_sha":self.admission_sha}
        commitment=H(raw(body))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.audit()
            if self.db.execute("SELECT 1 FROM admitted WHERE token=?",(token,)).fetchone():
                raise Hold("657 durable selection replay")
            if self.db.execute("SELECT 1 FROM admitted WHERE tip=?",(tip,)).fetchone():
                raise Hold("657 signed checkpoint already consumed")
            self.db.execute("""INSERT INTO admitted(
                token,branch_path,sequence,tip,predecessor,source_654_tip,
                original,original_sha,commitment) VALUES(?,?,?,?,?,?,?,?,?)""",
                (token,path,sequence,tip,predecessor,retained_654_tip,
                 original,original_sha,commitment))
            self.db.execute("COMMIT")
            return {"status":"ONE_USE_WITNESS_BRANCH_ADMITTED",
                    "commitment":commitment,"tip":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,token,externally_retained_commitment,expected_tip):
        checked(externally_retained_commitment);checked(expected_tip)
        self.audit()
        row=self.db.execute("""SELECT commitment,tip,original,branch_path
                               FROM admitted WHERE token=?""",(token,)).fetchone()
        if row is None or row[0]!=externally_retained_commitment or row[1]!=expected_tip:
            raise Hold("657 retained admission highwater mismatch")
        if H(row[2])!=expected_tip:raise Hold("657 original signed checkpoint altered")
        return {"status":"RETAINED_WITNESS_BRANCH_READBACK",
                "commitment":row[0],"original":row[2],"selected":row[3],
                "independent_finality":"HOLD"}
