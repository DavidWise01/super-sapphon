"""SAPPHON-613 — locally exercised signed highwater witness, fail-closed.

This reference requires the verifier's out-of-band pinned witness Ed25519
public key and a separately retained predecessor receipt. A process restart
does not reset one-use challenge admission. A source-owned DB replacement can
still roll back local state; only an externally retained trusted checkpoint
detects it. Not evidence of an independently operated custodian.
"""
import base64
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS="0"*64
PROTOCOL="SAPPHON-613-signed-highwater-v1"

class Hold(ValueError): pass

def canonical(record):
    return json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def valid_hex(value,length=64):
    if not isinstance(value,str) or re.fullmatch("[0-9a-f]{%d}"%length,value) is None:
        raise Hold("malformed hexadecimal identity")
    return value

def receipt_tip(receipt):
    return digest(canonical(receipt))

def check_receipt(receipt,public_key,witness_id,expected_predecessor=None,expected_seq=None):
    if not isinstance(receipt,dict) or set(receipt)!={"body","signature"}:
        raise Hold("receipt fields invalid")
    body=receipt["body"]
    if not isinstance(body,dict) or set(body)!={"protocol","witness_id","seq","previous",
        "challenge","source_sha256"}:
        raise Hold("signed receipt body invalid")
    if body["protocol"]!=PROTOCOL or body["witness_id"]!=witness_id:
        raise Hold("unrecognized witness enrollment")
    if type(body["seq"]) is not int or body["seq"]<1:
        raise Hold("invalid witness ordinal")
    valid_hex(body["previous"]);valid_hex(body["source_sha256"])
    challenge=body["challenge"]
    if not isinstance(challenge,str) or not 16<=len(challenge)<=128 or not challenge.isascii():
        raise Hold("malformed one-use challenge")
    if expected_predecessor is not None and body["previous"]!=expected_predecessor:
        raise Hold("historical rollback or divergent predecessor")
    if expected_seq is not None and body["seq"]!=expected_seq:
        raise Hold("historical ordinal rollback or gap")
    try:
        encoded=receipt["signature"]
        if not isinstance(encoded,str):raise Hold("missing witness signature")
        sig=base64.b64decode(encoded,validate=True)
        if len(sig)!=64:raise Hold("wrong Ed25519 signature length")
        public_key.verify(sig,canonical(body))
    except (ValueError,TypeError) as exc:
        raise Hold("invalid witness signature encoding") from exc
    except Exception as exc:
        raise Hold("witness signature verification failed") from exc
    return receipt_tip(receipt)

def check_successor(receipt,pinned_predecessor,public_key,witness_id):
    if pinned_predecessor is None:
        if receipt["body"]["seq"]!=1:raise Hold("genesis ordinal must be one")
        expected_tip=GENESIS;expected_seq=1
    else:
        check_receipt(pinned_predecessor,public_key,witness_id)
        expected_tip=receipt_tip(pinned_predecessor)
        expected_seq=pinned_predecessor["body"]["seq"]+1
    return check_receipt(receipt,public_key,witness_id,expected_tip,expected_seq)

class Witness:
    def __init__(self,path,private_key,witness_id):
        if not isinstance(witness_id,str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}",witness_id):
            raise Hold("invalid enrolled witness identifier")
        self.path=Path(path)
        self.key=private_key
        self.witness_id=witness_id
        self.public=private_key.public_key()
        self.db=sqlite3.connect(str(self.path),timeout=10,isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment
            (id INTEGER PRIMARY KEY CHECK (id=1), witness_id TEXT NOT NULL,
             public_key_hash TEXT NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS receipts
            (seq INTEGER PRIMARY KEY, challenge TEXT UNIQUE NOT NULL,
             tip TEXT UNIQUE NOT NULL, receipt BLOB NOT NULL)""")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            key_bytes=self.public.public_bytes_raw()
            fingerprint=digest(key_bytes)
            present=self.db.execute("SELECT witness_id,public_key_hash FROM enrollment WHERE id=1").fetchone()
            if present is None:
                self.db.execute("INSERT INTO enrollment VALUES(1,?,?)",(witness_id,fingerprint))
            elif present!=(witness_id,fingerprint):
                raise Hold("original witness enrollment replaced")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self): self.db.close()

    def latest(self):
        row=self.db.execute("SELECT receipt FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None

    def admit(self,challenge,source_sha256,retained_predecessor):
        valid_hex(source_sha256)
        if not isinstance(challenge,str) or not 16<=len(challenge)<=128 or not challenge.isascii():
            raise Hold("invalid challenge")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            local=self.latest()
            if local is None:
                if retained_predecessor is not None:
                    raise Hold("retained highwater absent from source journal")
                prev=GENESIS;seq=1
            else:
                check_receipt(local,self.public,self.witness_id)
                if retained_predecessor is None:
                    raise Hold("retained highwater required")
                check_receipt(retained_predecessor,self.public,self.witness_id)
                if receipt_tip(local)!=receipt_tip(retained_predecessor):
                    raise Hold("historical rollback or alternate journal ancestry")
                prev=receipt_tip(local);seq=local["body"]["seq"]+1
            if self.db.execute("SELECT 1 FROM receipts WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("challenge already consumed")
            body={"protocol":PROTOCOL,"witness_id":self.witness_id,"seq":seq,
                  "previous":prev,"challenge":challenge,"source_sha256":source_sha256}
            signature=base64.b64encode(self.key.sign(canonical(body))).decode()
            receipt={"body":body,"signature":signature}
            tip=receipt_tip(receipt)
            self.db.execute("INSERT INTO receipts(seq,challenge,tip,receipt) VALUES(?,?,?,?)",
                            (seq,challenge,tip,canonical(receipt)))
            self.db.execute("COMMIT")
            check_successor(receipt,retained_predecessor,self.public,self.witness_id)
            return receipt
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
