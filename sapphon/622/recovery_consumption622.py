"""SAPPHON-622 — signed one-use recovery challenge chained to frozen seal.

A caller-supplied, separately pinned prior acknowledgment is mandatory after
genesis. The current 621 seal, verifier tip and ordinal are authenticated
against the trusted seal digest before signing or consuming a challenge.
Consumption plus frozen signed acknowledgment share ONE SQLite transaction.
A roll back of the SQLite journal alone is denied by the retained signed
acknowledgment. This is a LOCAL reference, NOT independent operator custody.
"""
import base64
import json
import re
import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dual_highwater614 import Hold,raw,H,pub_bytes
from checkpoint619 import GENESIS,sha64
from frozen_highwater621 import read_seal

PROTOCOL="SAPPHON-622-recovery-consumption-v1"

def challenge_ok(value):
    if not isinstance(value,str) or re.fullmatch(r"[A-Za-z0-9_-]{16,128}",value) is None:
        raise Hold("invalid recovery challenge")
    return value

def verify_ack(ack,server_public,client_public,seal_identity,expected_seq=None,
               expected_previous=None,expected_seal=None):
    if not isinstance(ack,dict) or set(ack)!={"body","signature"}:
        raise Hold("invalid signed recovery acknowledgment")
    b=ack["body"]
    required={"protocol","ordinal","previous_ack","challenge","seal_sha256",
              "seal_identity","server_key","client_key"}
    if not isinstance(b,dict) or set(b)!=required or b["protocol"]!=PROTOCOL:
        raise Hold("invalid acknowledgment fields")
    if b["seal_identity"]!=seal_identity or b["server_key"]!=H(pub_bytes(server_public)) or b["client_key"]!=H(pub_bytes(client_public)):
        raise Hold("recovery enrollment substituted")
    if type(b["ordinal"]) is not int or b["ordinal"]<1:
        raise Hold("invalid recovery ordinal")
    sha64(b["previous_ack"]);sha64(b["seal_sha256"]);challenge_ok(b["challenge"])
    if expected_seq is not None and b["ordinal"]!=expected_seq:
        raise Hold("recovery ordinal rollback")
    if expected_previous is not None and b["previous_ack"]!=expected_previous:
        raise Hold("recovery historical predecessor mismatch")
    if expected_seal is not None and b["seal_sha256"]!=expected_seal:
        raise Hold("recovery seal substituted")
    try:
        token=ack["signature"]
        if not isinstance(token,str):raise ValueError("bad signature type")
        signature=base64.b64decode(token,validate=True)
        if len(signature)!=64:raise ValueError("bad signature length")
        server_public.verify(signature,raw(b))
    except Exception as exc:raise Hold("recovery acknowledgment signature invalid") from exc
    return H(raw(ack))

def signed_request(client_key,challenge,seal_hash,previous_ack):
    challenge_ok(challenge);sha64(seal_hash);sha64(previous_ack)
    b={"protocol":PROTOCOL,"challenge":challenge,"seal_sha256":seal_hash,
       "previous_ack":previous_ack}
    return base64.b64encode(client_key.sign(raw(b))).decode()

class RecoveryConsumption622:
    def __init__(self,path,server_key,client_public,seal_identity,seal_public):
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("recovery database symlink")
        self.key=server_key
        self.public=server_key.public_key()
        self.client=client_public
        self.identity=seal_identity
        self.seal_public=seal_public
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),
                server_sha TEXT,client_sha TEXT,seal_sha TEXT,seal_identity TEXT)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS consumed(
                ordinal INTEGER PRIMARY KEY, challenge TEXT UNIQUE NOT NULL,
                predecessor TEXT NOT NULL, ack_sha TEXT UNIQUE NOT NULL,
                acknowledgment BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            pins=(H(pub_bytes(self.public)),H(pub_bytes(client_public)),
                  H(pub_bytes(seal_public)),seal_identity)
            old=self.db.execute("SELECT server_sha,client_sha,seal_sha,seal_identity FROM enrollment WHERE id=1").fetchone()
            if old and old!=pins:raise Hold("recovery enrollment changed")
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?)",pins)
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT ordinal,predecessor,ack_sha,acknowledgment FROM consumed ORDER BY ordinal DESC LIMIT 1").fetchone()
        if row is None:return None
        ordinal,predecessor,digest,data=row
        try:ack=json.loads(data)
        except (ValueError,TypeError) as exc:raise Hold("malformed retained acknowledgment") from exc
        if data!=raw(ack) or H(data)!=digest:
            raise Hold("signed acknowledgment bytes altered")
        verify_ack(ack,self.public,self.client,self.identity,ordinal,predecessor)
        return ordinal,digest,ack

    def consume(self,verifier,frozen,seal_folder,seal_ordinal,verifier_tip,
                trusted_seal,challenge,client_signature,retained_prior):
        challenge_ok(challenge);sha64(verifier_tip);sha64(trusted_seal)
        if type(seal_ordinal) is not int or seal_ordinal<1:
            raise Hold("invalid seal ordinal")
        # Verifies local journal ordinal + pinned signed 621 seal.
        frozen.audit(verifier,seal_ordinal,verifier_tip,None if seal_ordinal==1 else self._prior_seal_for_audit(frozen,seal_ordinal),trusted_seal)
        body={"protocol":PROTOCOL,"challenge":challenge,
              "seal_sha256":trusted_seal,
              "previous_ack":GENESIS if retained_prior is None else H(raw(retained_prior))}
        try:
            if not isinstance(client_signature,str):raise ValueError("bad signature type")
            sig=base64.b64decode(client_signature,validate=True)
            if len(sig)!=64:raise ValueError("bad client signature")
            self.client.verify(sig,raw(body))
        except Exception as exc:raise Hold("signed recovery challenge invalid") from exc
        self.db.execute("BEGIN IMMEDIATE")
        try:
            local=self.latest()
            if retained_prior is None:
                if local is not None:raise Hold("retained acknowledgment required")
                previous=GENESIS;seq=1
            else:
                prevtip=verify_ack(retained_prior,self.public,self.client,self.identity)
                if local is None or prevtip!=local[1]:
                    raise Hold("recovery journal rollback or historical divergence")
                previous=prevtip;seq=local[0]+1
            if self.db.execute("SELECT 1 FROM consumed WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("replayed consumed challenge")
            b={"protocol":PROTOCOL,"ordinal":seq,"previous_ack":previous,
               "challenge":challenge,"seal_sha256":trusted_seal,
               "seal_identity":self.identity,"server_key":H(pub_bytes(self.public)),
               "client_key":H(pub_bytes(self.client))}
            ack={"body":b,"signature":base64.b64encode(self.key.sign(raw(b))).decode()}
            tip=verify_ack(ack,self.public,self.client,self.identity,seq,previous,trusted_seal)
            self.db.execute("INSERT INTO consumed VALUES(?,?,?,?,?)",
                            (seq,challenge,previous,tip,raw(ack)))
            self.db.execute("COMMIT")
            return {"status":"SIGNED_RECOVERY_CONSUMED","receipt":ack,"tip":tip,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def _prior_seal_for_audit(self,frozen,ordinal):
        path=Path(frozen.folder)/f"{frozen.identity}.{ordinal-1:012d}.seal.json"
        if path.is_symlink() or not path.is_file():raise Hold("prior seal missing")
        data=path.read_bytes()
        try:prior=json.loads(data)
        except ValueError as exc:raise Hold("prior seal malformed") from exc
        if data!=raw(prior)+b"\n":raise Hold("prior seal noncanonical")
        token=prior.get("signature")
        try:
            sig=base64.b64decode(token,validate=True)
            if len(sig)!=64:raise ValueError("short signature")
            frozen.public.verify(sig,raw(prior["body"]))
        except Exception as exc:raise Hold("prior seal signature invalid") from exc
        return H(raw(prior))
