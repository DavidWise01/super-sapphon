"""SAPPHON-616 — nonce-bound signed custody export readback (local reference).

Verifies an original SAPPHON-615 signed retained export against pinned keys
before consuming a new recovery challenge. The signed response and consumed
challenge commit atomically in ONE SQLite recovery journal. Caller retains
the expected export hash/highwater outside this journal. No network transport,
independently operated custodian, or cross-database atomicity is demonstrated.
"""
import base64
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import Hold, raw, H, pub_bytes
from custody_intake615 import read_export, strict_challenge, strict_sha

PROTOCOL="SAPPHON-616-recovery-readback-v1"

def verify_response(response,challenge,expected_export_hash,expected_source_tip,
                    expected_seq,identity,custody_public,recovery_public):
    strict_challenge(challenge)
    strict_sha(expected_export_hash);strict_sha(expected_source_tip)
    if not isinstance(response,dict) or set(response)!={"body","signature"}:
        raise Hold("invalid recovery response")
    body=response["body"]
    fields={"protocol","challenge","custodian_id","custodian_key","export_sha256",
            "source_tip","ordinal"}
    if not isinstance(body,dict) or set(body)!=fields:
        raise Hold("invalid recovery body")
    if body["protocol"]!=PROTOCOL or body["challenge"]!=challenge:
        raise Hold("recovery challenge substituted")
    if body["custodian_id"]!=identity or body["custodian_key"]!=H(pub_bytes(custody_public)):
        raise Hold("recovery custodian enrollment mismatch")
    if body["export_sha256"]!=expected_export_hash or body["source_tip"]!=expected_source_tip:
        raise Hold("stale or substituted highwater")
    if type(body["ordinal"]) is not int or body["ordinal"]!=expected_seq:
        raise Hold("recovery ordinal mismatch")
    try:
        token=response["signature"]
        if not isinstance(token,str):raise ValueError("invalid signature")
        signature=base64.b64decode(token,validate=True)
        if len(signature)!=64:raise ValueError("short signature")
        recovery_public.verify(signature,raw(body))
    except Exception as e:
        raise Hold("invalid recovery signature") from e
    return H(raw(response))

class Recovery616:
    def __init__(self,dbfile,export_dir,identity,custodian_key,pair_public,
                 client_public):
        if not isinstance(pair_public,dict) or len(pair_public)!=2:
            raise Hold("missing original pinned witness enrollment")
        self.folder=Path(export_dir)
        if not self.folder.is_dir() or self.folder.is_symlink():
            raise Hold("untrusted retained export directory")
        self.identity=identity
        self.key=custodian_key
        self.public=custodian_key.public_key()
        self.pair_public=pair_public
        self.client_public=client_public
        self.db=sqlite3.connect(str(dbfile),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrolled(
                id INTEGER PRIMARY KEY CHECK(id=1),name TEXT NOT NULL,
                custodian_sha TEXT NOT NULL,client_sha TEXT NOT NULL,
                original_keys_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS served(
                challenge TEXT PRIMARY KEY, ordinal INTEGER NOT NULL,
                export_sha256 TEXT NOT NULL,response BLOB NOT NULL)""")
            enrolled=(identity,H(pub_bytes(self.public)),H(pub_bytes(client_public)),
                      H(raw({k:H(pub_bytes(v)) for k,v in pair_public.items()})))
            self.db.execute("BEGIN IMMEDIATE")
            prior=self.db.execute("""SELECT name,custodian_sha,client_sha,original_keys_sha
                                      FROM enrolled WHERE id=1""").fetchone()
            if prior and prior!=enrolled:raise Hold("recovery enrollment changed")
            if not prior:self.db.execute("INSERT INTO enrolled VALUES(1,?,?,?,?)",enrolled)
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def readback(self,challenge,client_signature,paired,predecessor,ordinal,
                 expected_export_sha,expected_challenge=None):
        strict_challenge(challenge);strict_sha(expected_export_sha)
        if type(ordinal) is not int or ordinal<1:raise Hold("invalid recovery ordinal")
        request={"protocol":PROTOCOL,"challenge":challenge,"ordinal":ordinal,
                 "expected_export_sha256":expected_export_sha}
        try:
            if not isinstance(client_signature,str):raise ValueError("missing signature")
            signature=base64.b64decode(client_signature,validate=True)
            if len(signature)!=64:raise ValueError("short client signature")
            self.client_public.verify(signature,raw(request))
        except Exception as e:raise Hold("invalid signed client recovery challenge") from e
        # Verify original signed export against source and original predecessor first.
        record,export_sha=read_export(self.folder,self.identity,ordinal,
            self.public,paired,predecessor,self.pair_public,expected_challenge)
        if H(raw(record))!=export_sha or export_sha!=expected_export_sha:
            raise Hold("original retained export hash differs from pinned highwater")
        if ordinal!=paired["body"]["seq"]:
            raise Hold("wrong original ordinal")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.db.execute("SELECT 1 FROM served WHERE challenge=?",
                               (challenge,)).fetchone():
                raise Hold("recovery challenge already consumed")
            body={"protocol":PROTOCOL,"challenge":challenge,
                  "custodian_id":self.identity,
                  "custodian_key":H(pub_bytes(self.public)),
                  "export_sha256":export_sha,
                  "source_tip":record["body"]["pair_tip"],"ordinal":ordinal}
            response={"body":body,
                      "signature":base64.b64encode(self.key.sign(raw(body))).decode()}
            verify_response(response,challenge,export_sha,record["body"]["pair_tip"],
                            ordinal,self.identity,self.public,self.public)
            self.db.execute("INSERT INTO served VALUES(?,?,?,?)",
                            (challenge,ordinal,export_sha,raw(response)))
            self.db.execute("COMMIT")
            return response
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

def signed_request(client_key,challenge,ordinal,export_hash):
    strict_challenge(challenge);strict_sha(export_hash)
    body={"protocol":PROTOCOL,"challenge":challenge,"ordinal":ordinal,
          "expected_export_sha256":export_hash}
    return base64.b64encode(client_key.sign(raw(body))).decode()
