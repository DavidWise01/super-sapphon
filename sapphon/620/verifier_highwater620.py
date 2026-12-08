"""SAPPHON-620 — verifier-side monotonic checkpoint pin, local reference.

A verifier-controlled SQLite journal records authenticated SAPPHON-619
publication highwater. Every admission requires signed original checkpoint
readback and an explicit trusted CURRENT anchor supplied outside this journal.
Source-owned checkpoint rollback is rejected against the retained pin.
Replacement of the verifier journal AND its caller-held anchor cannot be
detected. All stores in CI share an administrator: independent custody HOLD.
"""
import json
import os
import sqlite3
from pathlib import Path
from dual_highwater614 import Hold,raw,H,pub_bytes,pair_tip
from checkpoint619 import (GENESIS,sha64,read_checkpoint,
                            checkpoint_path,verify_checkpoint)

PROTO="SAPPHON-620-verifier-highwater-v1"

class VerifierHighwater620:
    def __init__(self,dbpath,witness_id,witness_public):
        self.path=Path(dbpath)
        if self.path.is_symlink():raise Hold("verifier journal symlink denied")
        self.id=witness_id
        self.public=witness_public
        self.db=sqlite3.connect(str(self.path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS verifier_enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),witness TEXT NOT NULL,key_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS highwater(
                ordinal INTEGER PRIMARY KEY,tip TEXT UNIQUE NOT NULL,
                predecessor TEXT NOT NULL,receipt BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            expected=(self.id,H(pub_bytes(self.public)))
            previous=self.db.execute("SELECT witness,key_sha FROM verifier_enrollment WHERE id=1").fetchone()
            if previous is None:
                self.db.execute("INSERT INTO verifier_enrollment VALUES(1,?,?)",expected)
            elif previous!=expected:
                raise Hold("verifier witness enrollment substituted")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def tip(self):
        row=self.db.execute("SELECT ordinal,tip,predecessor,receipt FROM highwater ORDER BY ordinal DESC LIMIT 1").fetchone()
        if row is None:return None
        ordinal,tip,prev,blob=row
        try:receipt=json.loads(blob)
        except (UnicodeError,json.JSONDecodeError) as exc:raise Hold("verifier highwater malformed") from exc
        if blob!=raw(receipt) or H(blob)!=tip:
            raise Hold("verifier retained signed checkpoint altered")
        return ordinal,tip,prev,receipt

    def _require_anchor(self,anchor):
        local=self.tip()
        if local is None:
            if anchor is not None:raise Hold("source-owned verifier journal rollback or loss")
        elif anchor is None or sha64(anchor)!=local[1]:
            raise Hold("trusted external verifier highwater differs")
        return local

    def admit(self,publication_folder,paired,export_bytes,anchor):
        seq=paired["body"]["seq"]
        if type(seq) is not int or seq<1:raise Hold("invalid original ordinal")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            local=self._require_anchor(anchor)
            expected_seq=1 if local is None else local[0]+1
            if seq!=expected_seq:raise Hold("stale or skipped original checkpoint ordinal")
            expected_prev=GENESIS if local is None else local[1]
            receipt,tip=read_checkpoint(publication_folder,self.id,seq,self.public,
                                         paired,export_bytes,expected_prev)
            if local is not None:
                if local[3]["body"]["ordinal"]!=local[0]:
                    raise Hold("prior highwater ordinal altered")
                if local[3]["body"]["witness_key"]!=H(pub_bytes(self.public)):
                    raise Hold("prior witness key altered")
                if local[3]["body"]["prior_checkpoint"]!=local[2]:
                    raise Hold("prior witness predecessor altered")
            self.db.execute("INSERT INTO highwater VALUES(?,?,?,?)",
                            (seq,tip,expected_prev,raw(receipt)))
            self.db.execute("COMMIT")
            return {"status":"VERIFIER_PIN_ADMITTED","ordinal":seq,"tip":tip,
                    "independent_operator":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def audit(self,publication_folder,paired,export_bytes,anchor):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            local=self._require_anchor(anchor)
            if local is None:raise Hold("no retained verifier highwater")
            seq=paired["body"]["seq"]
            if seq!=local[0]:raise Hold("source checkpoint rollback or stale ordinal")
            record,tip=read_checkpoint(publication_folder,self.id,seq,self.public,
                                        paired,export_bytes,local[2])
            if tip!=local[1] or raw(record)!=raw(local[3]):
                raise Hold("signed checkpoint changed from retained highwater")
            self.db.execute("COMMIT")
            return {"status":"EXACT_RETAINED_VERIFIER_HIGHWATER",
                    "ordinal":seq,"tip":tip,"independent_operator":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
