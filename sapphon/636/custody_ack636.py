"""SAPPHON-636 — signed durable custody acknowledgement and interrupted-commit recovery.

A separate authority key and SQLite journal retain the acknowledged highwater.
This reference model is NOT independent custody when both journals are on the
same machine / administered by the same operator. The local 634 response is not
final until the authority persistently signs the exact successor pin.
"""
import base64
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from custody_challenge634 import verify_response
from retained_pin635 import sign_pin,verify_pin

DOMAIN="SAPPHON-636-signed-ack-v1"

class CustodyAck636:
    def __init__(self,path,identity,key,service634):
        self.path=Path(path)
        if self.path.is_symlink(): raise Hold("symlinked acknowledgement journal")
        if self.path.resolve()==service634.path.resolve():
            raise Hold("acknowledgement journal cannot be challenge journal")
        self.identity=identity
        self.key=key
        self.public=key.public_key()
        self.service=service634
        if pub_bytes(self.public) in {
            pub_bytes(service634.public),pub_bytes(service634.client),
            pub_bytes(service634.high.public)
        }: raise Hold("independent role keys required")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                  id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
                  authority TEXT NOT NULL, server TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS acknowledged(
                  seq INTEGER PRIMARY KEY, tip TEXT UNIQUE NOT NULL,
                  predecessor TEXT NOT NULL, receipt BLOB NOT NULL,
                  response BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            expected=(identity,H(pub_bytes(self.public)),H(pub_bytes(service634.public)))
            stored=self.db.execute("SELECT identity,authority,server FROM enrollment WHERE id=1").fetchone()
            if stored is None:
                self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?)",expected)
            elif stored!=expected:
                raise Hold("ack authority enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,tip,predecessor,receipt,response FROM acknowledged ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            return 0,GENESIS,sign_pin(self.key,self.identity,0,GENESIS)
        seq,tip,predecessor,pin_bytes,response_bytes=row
        import json
        try:
            signed=json.loads(pin_bytes)
            response=json.loads(response_bytes)
        except (ValueError,TypeError) as exc: raise Hold("ack journal malformed") from exc
        if raw(signed)!=pin_bytes or raw(response)!=response_bytes:
            raise Hold("ack journal noncanonical")
        if verify_pin(signed,self.public,self.identity)!=(seq,tip):
            raise Hold("ack journal signature mismatch")
        if verify_response(response,self.service.public,self.service.client,
                           self.service.identity)!=tip:
            raise Hold("ack response altered")
        if response["body"]["response_sequence"]!=seq or response["body"]["previous_response"]!=predecessor:
            raise Hold("ack journal ancestry mismatch")
        return seq,tip,signed

    def acknowledge(self,prior_pin,response,original_journal,
                    previous_checkpoint=None,previous_ack=None):
        """Finalize a committed local 634 response after exact original readback.

        Retrying the same acknowledgement is rejected rather than returning
        a second signed acknowledgement. Crash before COMMIT is retryable;
        crash after COMMIT requires reading latest(), not replaying admission.
        """
        if original_journal is None: raise Hold("original source journal required")
        prior_seq,prior_tip=verify_pin(prior_pin,self.public,self.identity)
        tip=verify_response(response,self.service.public,self.service.client,
                            self.service.identity,prior=prior_tip)
        b=response["body"]
        if b["response_sequence"]!=prior_seq+1:
            raise Hold("ack sequence not immediate successor")
        self.service.high.audit(b["ordinal"],b["checkpoint"],
                                previous_checkpoint,previous_ack,original_journal)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            seq,old_tip,_=self.latest()
            if (seq,old_tip)!=(prior_seq,prior_tip):
                raise Hold("stale/replayed acknowledgement pin")
            local=self.service.latest()
            if local is None or local[0]!=seq+1 or local[1]!=tip or local[2]!=response:
                raise Hold("local response not exact unacknowledged successor")
            next_pin=sign_pin(self.key,self.identity,seq+1,tip)
            self.db.execute("INSERT INTO acknowledged VALUES(?,?,?,?,?)",
                           (seq+1,tip,prior_tip,raw(next_pin),raw(response)))
            self.db.execute("COMMIT")
            return {"pin":next_pin,"tip":tip,"sequence":seq+1,
                    "status":"SIGNED_LOCAL_AUTHORITY_ACK",
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
