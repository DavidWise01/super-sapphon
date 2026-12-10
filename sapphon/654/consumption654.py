"""SAPPHON-654 durable cross-session one-use reconciliation consumption.
Local SQLite fixture is not independently operated custody. Finality HOLD.
"""
import json,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-654-reconciliation-consumption-v1"

def checkhash(v):
    if not isinstance(v,str) or not HASH.fullmatch(v):raise Hold("654 trusted digest required")
    return v

class Consumption654:
    def __init__(self,path,admission653):
        self.path=Path(path);self.parent=admission653
        if self.path.is_symlink() or self.path.resolve()==admission653.path.resolve():
            raise Hold("654 unsafe ledger path")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS parent(
               id INTEGER PRIMARY KEY CHECK(id=1),path TEXT NOT NULL,
               identity TEXT NOT NULL,key_sha TEXT NOT NULL,
               checkpoint TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS records(
               sequence INTEGER PRIMARY KEY,token TEXT UNIQUE NOT NULL,
               admission_token TEXT UNIQUE NOT NULL,
               admission_sha TEXT UNIQUE NOT NULL,
               source_highwater TEXT NOT NULL,source_sequence INTEGER NOT NULL,
               original BLOB NOT NULL,original_sha TEXT NOT NULL,
               predecessor TEXT NOT NULL,highwater TEXT UNIQUE NOT NULL)""")
            binding=(str(admission653.path.resolve()),admission653.identity,
                     admission653.keysha,admission653.checkpoint)
            self.db.execute("BEGIN IMMEDIATE")
            old=self.db.execute("SELECT path,identity,key_sha,checkpoint FROM parent WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO parent VALUES(1,?,?,?,?)",binding)
            elif old!=binding:raise Hold("654 original parent enrollment changed")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise
    def close(self):self.db.close()
    def inspect(self):
        rows=self.db.execute("""SELECT sequence,token,admission_token,admission_sha,
          source_highwater,source_sequence,original,original_sha,
          predecessor,highwater FROM records ORDER BY sequence""").fetchall()
        prior=GENESIS
        for i,row in enumerate(rows,1):
            seq,token,admtoken,admsha,src,srcseq,original,originalsha,previous,tip=row
            if seq!=i or previous!=prior or H(original)!=originalsha or originalsha!=src:
                raise Hold("654 retained reconciliation history altered")
            try:obj=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("654 original receipt malformed") from exc
            if raw(obj)!=original:raise Hold("654 original receipt noncanonical")
            body={"domain":DOMAIN,"sequence":seq,"token":token,"admission_token":admtoken,
                  "admission_sha":admsha,"source_highwater":src,"source_sequence":srcseq,
                  "original_sha":originalsha,"predecessor":previous,"parent_key":self.parent.keysha}
            if H(raw(body))!=tip:raise Hold("654 retained reconciliation hash altered")
            prior=tip
        return len(rows),prior
    def consume(self,token,admission_token,admission_sha,source_sequence,source_highwater,
                expected_predecessor):
        if not isinstance(token,str) or not NONCE.fullmatch(token):
            raise Hold("654 reconciliation nonce invalid")
        if type(source_sequence) is not int or source_sequence<1:raise Hold("654 sequence invalid")
        for h in (admission_sha,source_highwater,expected_predecessor):checkhash(h)
        original=self.parent.reconcile(admission_token,admission_sha,source_sequence,source_highwater)["exact_original"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            n,prior=self.inspect()
            if prior!=expected_predecessor:raise Hold("654 retained predecessor conflict")
            if self.db.execute("SELECT 1 FROM records WHERE token=?",(token,)).fetchone():
                raise Hold("654 consumed reconciliation token replay")
            if self.db.execute("SELECT 1 FROM records WHERE admission_token=? OR admission_sha=?",
                               (admission_token,admission_sha)).fetchone():
                raise Hold("654 original admission already reconciled")
            seq=n+1;osh=H(original)
            body={"domain":DOMAIN,"sequence":seq,"token":token,"admission_token":admission_token,
                  "admission_sha":admission_sha,"source_highwater":source_highwater,
                  "source_sequence":source_sequence,"original_sha":osh,
                  "predecessor":prior,"parent_key":self.parent.keysha}
            tip=H(raw(body))
            self.db.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (seq,token,admission_token,admission_sha,source_highwater,
                  source_sequence,original,osh,prior,tip))
            self.db.execute("COMMIT")
            return {"sequence":seq,"highwater":tip,"original_sha":osh,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
    def recover(self,token,trusted_tip,expected_admission_sha):
        checkhash(trusted_tip);checkhash(expected_admission_sha)
        seq,tip=self.inspect()
        if seq<1 or tip!=trusted_tip:raise Hold("654 retained reconciliation highwater mismatch")
        row=self.db.execute("""SELECT admission_token,admission_sha,source_sequence,
                       source_highwater,original,highwater FROM records WHERE token=?""",(token,)).fetchone()
        if row is None or row[1]!=expected_admission_sha or row[5]!=tip:
            raise Hold("654 consumed reconciliation not current")
        original=self.parent.reconcile(row[0],row[1],row[2],row[3])["exact_original"]
        if original!=row[4]:raise Hold("654 original admission bytes substituted")
        return {"status":"RECONCILIATION_READBACK","sequence":seq,"highwater":tip,
                "original":original,"independent_finality":"HOLD"}
