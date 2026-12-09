"""SAPPHON-640: dual signed highwater quorum and cross-domain fork refusal.

Two independently keyed SAPPHON-639 *simulated* domains must agree on exact
signed succession ancestry. The pair journal is an additional fail-closed
receipt, not an independent third party. All stores remain CI-owned.
"""
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from external_highwater639 import verify_highwater
from witness_succession638 import verify_succession

class DualHighwater640:
    def __init__(self,path,domain_a,domain_b):
        self.path=Path(path)
        self.a,self.b=domain_a,domain_b
        if domain_a.succession is not domain_b.succession:
            raise Hold("domains must authenticate same source succession")
        if domain_a.identity!=domain_b.identity:
            raise Hold("domain identity mismatch")
        if domain_a.path.resolve()==domain_b.path.resolve() or pub_bytes(domain_a.public)==pub_bytes(domain_b.public):
            raise Hold("distinct highwater keys and journals required")
        if self.path.is_symlink() or self.path.resolve() in {domain_a.path.resolve(),domain_b.path.resolve(),domain_a.succession.path.resolve()}:
            raise Hold("pair journal must be separate")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
                witness_a TEXT NOT NULL,witness_b TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS paired(
                seq INTEGER PRIMARY KEY,tip TEXT UNIQUE NOT NULL,
                previous_pair TEXT NOT NULL,a_digest TEXT NOT NULL,
                b_digest TEXT NOT NULL,digest TEXT UNIQUE NOT NULL,
                record BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            want=(domain_a.identity,H(pub_bytes(domain_a.public)),H(pub_bytes(domain_b.public)))
            old=self.db.execute("SELECT identity,witness_a,witness_b FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?)",want)
            elif old!=want:raise Hold("dual domain enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,tip,previous_pair,a_digest,b_digest,digest,record FROM paired ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,GENESIS
        seq,tip,previous,da,db,digest,data=row
        try:record=json.loads(data)
        except (TypeError,ValueError) as exc:raise Hold("paired record malformed") from exc
        if raw(record)!=data or H(data)!=digest:
            raise Hold("paired record changed")
        if set(record)!={"protocol","sequence","tip","previous_pair","a_digest","b_digest"} or record["protocol"]!="SAPPHON-640-dual-witness-v1":
            raise Hold("paired fields invalid")
        if (record["sequence"],record["tip"],record["previous_pair"],record["a_digest"],record["b_digest"])!=(seq,tip,previous,da,db):
            raise Hold("paired ancestry mismatch")
        return seq,tip,digest

    def verify_current(self):
        a_seq,a_tip,a_digest,a_record=self.a.latest()
        b_seq,b_tip,b_digest,b_record=self.b.latest()
        if (a_seq,a_tip)!=(b_seq,b_tip):
            raise Hold("cross-domain fork or rollback")
        if a_seq:
            if verify_highwater(a_record,self.a.public,self.a.identity,self.a.succession.public)!=a_digest:
                raise Hold("witness A signature mismatch")
            if verify_highwater(b_record,self.b.public,self.b.identity,self.b.succession.public)!=b_digest:
                raise Hold("witness B signature mismatch")
            if a_record["body"]["previous_highwater"]=="" or b_record["body"]["previous_highwater"]=="":
                raise Hold("witness ancestry missing")
            # Each store also checks the exact retained original 638 receipt.
            local_seq,local_tip,_=self.a.succession.latest()
            if (local_seq,local_tip)!=(a_seq,a_tip):
                raise Hold("paired witnesses detect succession rollback")
        else:
            if a_record is not None or b_record is not None:
                raise Hold("genesis witness record substituted")
        return a_seq,a_tip,a_digest,b_digest

    def pair(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            seq,tip,da,db=self.verify_current()
            oldseq,oldtip,old_digest=self.latest()
            if seq!=oldseq+1:
                raise Hold("paired witness replay or missing successor")
            # A and B contain the exact same signed succession tip.
            if seq==1 and oldtip!=GENESIS: raise Hold("pair genesis changed")
            record={"protocol":"SAPPHON-640-dual-witness-v1","sequence":seq,
                    "tip":tip,"previous_pair":old_digest,
                    "a_digest":da,"b_digest":db}
            digest=H(raw(record))
            self.db.execute("INSERT INTO paired VALUES(?,?,?,?,?,?,?)",
                            (seq,tip,old_digest,da,db,digest,raw(record)))
            self.db.execute("COMMIT")
            return {"sequence":seq,"tip":tip,"pair_digest":digest,
                    "witness_a_digest":da,"witness_b_digest":db,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def observe(self):
        a_seq,a_tip,da,db=self.verify_current()
        seq,tip,digest=self.latest()
        if (a_seq,a_tip)!=(seq,tip):
            raise Hold("paired highwater missing or rolled back")
        if seq:
            row=self.db.execute("SELECT a_digest,b_digest FROM paired WHERE seq=?",(seq,)).fetchone()
            if row!=(da,db):
                raise Hold("paired witness record substitution")
        return seq,tip
