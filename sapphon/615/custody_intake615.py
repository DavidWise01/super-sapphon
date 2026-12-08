"""SAPPHON-615 — signed external-custody intake protocol (local reference).

An enrolled custodian signs a challenge bound to an authentic SAPPHON-614
paired receipt, then writes an immutable export to a SEPARATE DIRECTORY.
All key pins are supplied out-of-band by the verifier. A source owner cannot
silently replace a receipt while the separately retained exact signed export
is trusted. This reference has ONE CI administrator for everything, therefore
does not establish actual independent custody or distributed atomicity.
"""
import base64
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from dual_highwater614 import (Hold,raw,H,pub_bytes,pair_tip,verify_pair,
                                verify_pair_authentic)

PROTO="SAPPHON-615-custody-intake-v1"

def strict_sha(s):
    if not isinstance(s,str) or re.fullmatch(r"[a-f0-9]{64}",s) is None:
        raise Hold("invalid retained SHA256 identity")
    return s

def strict_challenge(s):
    if not isinstance(s,str) or re.fullmatch(r"[A-Za-z0-9_-]{16,128}",s) is None:
        raise Hold("invalid custody challenge")
    return s

def verify_attestation(record,public,identity,paired,predecessor,pair_public,
                       expected_challenge=None):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("invalid custody attestation")
    body=record["body"]
    fields={"protocol","custodian_id","custodian_key","pair_tip","previous_tip",
            "seq","source_sha256","challenge"}
    if not isinstance(body,dict) or set(body)!=fields:
        raise Hold("invalid signed custody body")
    if body["protocol"]!=PROTO or body["custodian_id"]!=identity:
        raise Hold("wrong custodian enrollment")
    if body["custodian_key"]!=H(pub_bytes(public)):
        raise Hold("custodian key substituted")
    if body["pair_tip"]!=pair_tip(paired):
        raise Hold("substituted original paired receipt")
    verify_pair(paired,pair_public,predecessor)
    expected_previous="0"*64 if predecessor is None else pair_tip(predecessor)
    if body["previous_tip"]!=expected_previous:
        raise Hold("conflicting predecessor tip")
    if body["seq"]!=paired["body"]["seq"] or type(body["seq"]) is not int:
        raise Hold("source receipt ordinal mismatch")
    if body["source_sha256"]!=paired["body"]["source_sha256"]:
        raise Hold("source bytes commitment mismatch")
    strict_sha(body["source_sha256"])
    strict_challenge(body["challenge"])
    if expected_challenge is not None and body["challenge"]!=expected_challenge:
        raise Hold("replayed or substituted custody challenge")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64:raise ValueError("bad signature length")
        public.verify(sig,raw(body))
    except Exception as e:
        raise Hold("invalid custodian signature") from e
    return H(raw(record))

def export_path(folder,identity,seq):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}",identity):
        raise Hold("invalid custodian identity")
    if type(seq) is not int or seq<1:raise Hold("invalid export ordinal")
    return Path(folder)/f"{identity}.{seq:012d}.json"

def read_export(folder,identity,seq,public,paired,predecessor,pair_public,
                challenge=None):
    path=export_path(folder,identity,seq)
    if path.is_symlink() or not path.is_file():
        raise Hold("missing retained original export")
    try:
        data=path.read_bytes()
        if len(data)>8192:raise Hold("oversized export")
        record=json.loads(data)
        if data!=raw(record)+b"\n":
            raise Hold("noncanonical retained export")
    except (OSError,UnicodeError,json.JSONDecodeError) as e:
        raise Hold("invalid retained export bytes") from e
    tip=verify_attestation(record,public,identity,paired,predecessor,
                           pair_public,challenge)
    return record,tip

class Custodian:
    def __init__(self,dbfile,export_dir,identity,signing_key,pair_public):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}",identity):
            raise Hold("invalid custodian identity")
        if not isinstance(pair_public,dict) or len(pair_public)!=2:
            raise Hold("two original enrolled keys required")
        self.identity=identity
        self.key=signing_key
        self.public=signing_key.public_key()
        self.pair_public=pair_public
        if pub_bytes(self.public) in {pub_bytes(k) for k in pair_public.values()}:
            raise Hold("custody signer must be distinct from original witnesses")
        self.folder=Path(export_dir)
        if not self.folder.is_dir() or self.folder.is_symlink():
            raise Hold("export directory absent or symlinked")
        self.db=sqlite3.connect(str(dbfile),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("CREATE TABLE IF NOT EXISTS enrollment(id INTEGER PRIMARY KEY CHECK(id=1),name TEXT,key_sha TEXT)")
            self.db.execute("CREATE TABLE IF NOT EXISTS consumed(challenge TEXT PRIMARY KEY,receipt_sha TEXT UNIQUE,seq INTEGER UNIQUE)")
            self.db.execute("BEGIN IMMEDIATE")
            prior=self.db.execute("SELECT name,key_sha FROM enrollment WHERE id=1").fetchone()
            expected=(identity,H(pub_bytes(self.public)))
            if prior is None:
                self.db.execute("INSERT INTO enrollment VALUES(1,?,?)",expected)
            elif prior!=expected:
                raise Hold("custodian enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def attest(self,paired,predecessor,challenge):
        strict_challenge(challenge)
        verify_pair(paired,self.pair_public,predecessor)
        seq=paired["body"]["seq"]
        filename=export_path(self.folder,self.identity,seq)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if filename.exists() or filename.is_symlink():
                raise Hold("retained receipt export already exists")
            if self.db.execute("SELECT 1 FROM consumed WHERE challenge=? OR seq=?",
                               (challenge,seq)).fetchone():
                raise Hold("custody challenge or ordinal already consumed")
            body={"protocol":PROTO,"custodian_id":self.identity,
                  "custodian_key":H(pub_bytes(self.public)),
                  "pair_tip":pair_tip(paired),
                  "previous_tip":"0"*64 if predecessor is None else pair_tip(predecessor),
                  "seq":seq,"source_sha256":paired["body"]["source_sha256"],
                  "challenge":challenge}
            sig=base64.b64encode(self.key.sign(raw(body))).decode()
            record={"body":body,"signature":sig}
            tip=verify_attestation(record,self.public,self.identity,paired,
                                    predecessor,self.pair_public,challenge)
            self.db.execute("INSERT INTO consumed VALUES(?,?,?)",
                            (challenge,tip,seq))
            # Commit local one-use consumption FIRST. There is no cross-store atomicity:
            # any failure to write the external export afterward is HOLD.
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        fd=None
        try:
            fd=os.open(filename,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as out:
                fd=None
                out.write(raw(record)+b"\n")
                out.flush();os.fsync(out.fileno())
            dirfd=os.open(self.folder,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(dirfd)
            finally:os.close(dirfd)
        except BaseException:
            if fd is not None:os.close(fd)
            raise
        read_export(self.folder,self.identity,seq,self.public,paired,predecessor,
                    self.pair_public,challenge)
        return record
