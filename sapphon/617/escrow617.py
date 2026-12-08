"""SAPPHON-617 — exact signed receipt escrow for interrupted detached export.

A NEW admission path alongside the original SAPPHON-615 implementation.
An exact canonical custodian-signed receipt and its consumed challenge are
committed in ONE SQLite transaction before create-only detached export.
On interruption, reconciliation copies ONLY that frozen signed byte sequence,
not a newly constructed receipt or a new signature. Source-owned escrow is
NOT an independent custodian or atomic distributed storage.
"""
import base64
import json
import os
import sqlite3
from pathlib import Path
from dual_highwater614 import Hold, raw, H, pub_bytes, pair_tip, verify_pair
from custody_intake615 import Custodian, PROTO as CUSTODY_PROTO, export_path, strict_challenge, read_export, verify_attestation

class Custodian617(Custodian):
    def __init__(self,dbfile,export_dir,identity,signing_key,pair_public):
        super().__init__(dbfile,export_dir,identity,signing_key,pair_public)
        self.db.execute("""CREATE TABLE IF NOT EXISTS escrow617(
            seq INTEGER PRIMARY KEY,
            challenge TEXT NOT NULL UNIQUE,
            signed_receipt BLOB NOT NULL,
            receipt_sha256 TEXT NOT NULL UNIQUE)""")

    def _publish(self,seq,data):
        dest=export_path(self.folder,self.identity,seq)
        if dest.is_symlink():raise Hold("symlinked custody export")
        if dest.exists():
            if not dest.is_file() or dest.read_bytes()!=data:
                raise Hold("existing detached export differs from signed escrow")
            return "EXISTING_EXACT"
        fd=None
        try:
            fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as f:
                fd=None
                f.write(data);f.flush();os.fsync(f.fileno())
            dirfd=os.open(self.folder,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(dirfd)
            finally:os.close(dirfd)
        except BaseException:
            if fd is not None:os.close(fd)
            raise
        if dest.read_bytes()!=data:raise Hold("export post-write readback mismatch")
        return "NEW_EXACT"

    def admit617(self,paired,predecessor,challenge,interrupt=None):
        strict_challenge(challenge)
        verify_pair(paired,self.pair_public,predecessor)
        seq=paired["body"]["seq"]
        dest=export_path(self.folder,self.identity,seq)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if dest.exists() or dest.is_symlink():
                raise Hold("existing original export; no repeat admission")
            if self.db.execute("SELECT 1 FROM consumed WHERE challenge=? OR seq=?",
                               (challenge,seq)).fetchone():
                raise Hold("consumed challenge or ordinal")
            body={"protocol":CUSTODY_PROTO,"custodian_id":self.identity,
                  "custodian_key":H(pub_bytes(self.public)),
                  "pair_tip":pair_tip(paired),
                  "previous_tip":"0"*64 if predecessor is None else pair_tip(predecessor),
                  "seq":seq,"source_sha256":paired["body"]["source_sha256"],
                  "challenge":challenge}
            record={"body":body,
                    "signature":base64.b64encode(self.key.sign(raw(body))).decode()}
            tip=verify_attestation(record,self.public,self.identity,paired,predecessor,
                                   self.pair_public,challenge)
            exact=raw(record)+b"\n"
            self.db.execute("INSERT INTO consumed VALUES(?,?,?)",(challenge,tip,seq))
            self.db.execute("INSERT INTO escrow617 VALUES(?,?,?,?)",
                            (seq,challenge,exact,H(exact)))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        if interrupt:interrupt("after_commit_before_export")
        status=self._publish(seq,exact)
        if interrupt:interrupt("after_export_before_return")
        recovered,actual=read_export(self.folder,self.identity,seq,self.public,paired,
                                     predecessor,self.pair_public,challenge)
        if recovered!=record or actual!=tip:
            raise Hold("exported receipt identity mismatch")
        return {"status":status,"receipt":record,"receipt_sha256":H(exact)}

    def reconcile617(self,seq,paired,predecessor,challenge):
        strict_challenge(challenge)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("""SELECT challenge,signed_receipt,receipt_sha256
                                     FROM escrow617 WHERE seq=?""",(seq,)).fetchone()
            if row is None:raise Hold("original signed escrow missing; no reconstruction")
            old_challenge,data,digest=row
            if old_challenge!=challenge or H(data)!=digest:
                raise Hold("escrow identity or challenge substituted")
            consumed=self.db.execute("""SELECT receipt_sha,seq FROM consumed
                                         WHERE challenge=?""",(challenge,)).fetchone()
            try:record=json.loads(data)
            except (UnicodeError,json.JSONDecodeError) as exc:
                raise Hold("original signed escrow malformed") from exc
            if data!=raw(record)+b"\n":raise Hold("noncanonical signed escrow")
            signed_tip=verify_attestation(record,self.public,self.identity,
                                          paired,predecessor,self.pair_public,challenge)
            if consumed!=(signed_tip,seq):
                raise Hold("consumption record differs from protected original")
            # Keep the local lock through publish: two processes cannot race to recreate
            # a missing path with distinct receipt identities.
            status=self._publish(seq,data)
            recovered,tip=read_export(self.folder,self.identity,seq,self.public,
                                      paired,predecessor,self.pair_public,challenge)
            if recovered!=record or tip!=signed_tip:
                raise Hold("reconciled original receipt differs")
            self.db.execute("COMMIT")
            return {"status":status,"receipt":record,"receipt_sha256":digest}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
