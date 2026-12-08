"""SAPPHON-614 — two enrolled Ed25519 witnesses, signed paired highwater.

The two keys are logically distinct; in the tests BOTH are controlled by the
same local CI administrator. An external second operator is NOT qualified.
One SQLite admission transaction consumes a challenge and saves both signed
contributions, bound to the exact previous *paired* receipt. The verifier must
retain a predecessor outside this database to detect replacement/rollback.
No atomicity across independent custodial services is claimed.
"""
import base64
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTO="SAPPHON-614-dual-witness-highwater-v1"
GENESIS="0"*64

class Hold(ValueError): pass

def raw(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def H(x):return hashlib.sha256(x).hexdigest()

def hex64(x):
    if not isinstance(x,str) or re.fullmatch("[0-9a-f]{64}",x) is None:
        raise Hold("invalid 256-bit commitment")
    return x

def pub_bytes(key):
    return key.public_bytes(encoding=serialization.Encoding.Raw,
                            format=serialization.PublicFormat.Raw)

def pair_tip(pair):return H(raw(pair))

def enroll(keys):
    if not isinstance(keys,dict) or len(keys)!=2:
        raise Hold("exactly two enrolled witnesses required")
    public={}
    for name,key in keys.items():
        if not isinstance(name,str) or not re.fullmatch("[A-Za-z0-9_-]{8,64}",name):
            raise Hold("invalid witness identity")
        if not hasattr(key,"public_key"):
            raise Hold("signer not enrolled")
        public[name]=key.public_key()
    if len({pub_bytes(x) for x in public.values()})!=2:
        raise Hold("witness keys must be distinct")
    return public

def verify_pair(pair,pinned_public,predecessor=None):
    if not isinstance(pinned_public,dict) or len(pinned_public)!=2:
        raise Hold("two independently enrolled public keys required")
    if len({pub_bytes(k) for k in pinned_public.values()})!=2:
        raise Hold("duplicate witness key enrollment")
    if not isinstance(pair,dict) or set(pair)!={"body","signatures"}:
        raise Hold("invalid paired receipt fields")
    body=pair["body"];signatures=pair["signatures"]
    if not isinstance(body,dict) or set(body)!={"protocol","seq","previous",
            "challenge","source_sha256","enrollment"}:
        raise Hold("invalid signed body")
    if body["protocol"]!=PROTO or type(body["seq"]) is not int or body["seq"]<1:
        raise Hold("bad signed pair protocol or ordinal")
    hex64(body["previous"]);hex64(body["source_sha256"])
    challenge=body["challenge"]
    if not isinstance(challenge,str) or re.fullmatch("[A-Za-z0-9_-]{16,128}",challenge) is None:
        raise Hold("malformed one-use challenge")
    expected_enrollment={name:H(pub_bytes(key)) for name,key in pinned_public.items()}
    if body["enrollment"]!=expected_enrollment:
        raise Hold("witness enrollment substitution")
    if not isinstance(signatures,dict) or set(signatures)!=set(expected_enrollment):
        raise Hold("missing or substituted witness signature")
    for name,key in pinned_public.items():
        token=signatures[name]
        if not isinstance(token,str):raise Hold("missing signature encoding")
        try:
            signed=base64.b64decode(token,validate=True)
            if len(signed)!=64:raise ValueError("wrong signature size")
            key.verify(signed,raw(body))
        except Exception as exc:
            raise Hold("invalid witness signature") from exc
    if predecessor is None:
        if body["seq"]!=1 or body["previous"]!=GENESIS:
            raise Hold("unsigned or non-genesis predecessor")
    else:
        # cryptographically verify predecessor using SAME externally enrolled keys.
        verify_pair_authentic(predecessor,pinned_public)
        if body["previous"]!=pair_tip(predecessor):
            raise Hold("rollback or conflicting historical predecessor")
        if body["seq"]!=predecessor["body"]["seq"]+1:
            raise Hold("ordinal replay, gap or rollback")
    return pair_tip(pair)

def verify_pair_authentic(pair,public):
    """Validate signatures/shape without asserting this is a genesis receipt."""
    if not isinstance(pair,dict) or set(pair)!={"body","signatures"}:
        raise Hold("invalid predecessor receipt")
    body=pair["body"]
    if not isinstance(body,dict) or set(body)!={"protocol","seq","previous",
            "challenge","source_sha256","enrollment"} or body["protocol"]!=PROTO:
        raise Hold("invalid predecessor body")
    if type(body["seq"]) is not int or body["seq"]<1:raise Hold("bad predecessor ordinal")
    hex64(body["previous"]);hex64(body["source_sha256"])
    if not isinstance(body["challenge"],str) or re.fullmatch(
        "[A-Za-z0-9_-]{16,128}",body["challenge"]) is None:
        raise Hold("bad predecessor challenge")
    if body["enrollment"]!={n:H(pub_bytes(k)) for n,k in public.items()}:
        raise Hold("predecessor witness enrollment substitution")
    if not isinstance(pair["signatures"],dict) or set(pair["signatures"])!=set(public):
        raise Hold("predecessor signatures missing")
    for name,key in public.items():
        try:
            encoded=pair["signatures"][name]
            if not isinstance(encoded,str):raise ValueError("not base64")
            sig=base64.b64decode(encoded,validate=True)
            if len(sig)!=64:raise ValueError("short signature")
            key.verify(sig,raw(body))
        except Exception as exc:
            raise Hold("invalid predecessor signature") from exc
    return pair_tip(pair)

class DualWitnessJournal:
    def __init__(self,path,keys):
        self.public=enroll(keys)
        self.keys=keys
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS enrollment(name TEXT PRIMARY KEY,key_sha TEXT NOT NULL)")
        self.db.execute("""CREATE TABLE IF NOT EXISTS receipts
            (seq INTEGER PRIMARY KEY,challenge TEXT NOT NULL UNIQUE,
             tip TEXT NOT NULL UNIQUE,receipt BLOB NOT NULL)""")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            enrollment={name:H(pub_bytes(k)) for name,k in self.public.items()}
            old=dict(self.db.execute("SELECT name,key_sha FROM enrollment"))
            if old and old!=enrollment:raise Hold("journal enrollment changed")
            if not old:
                for name,fingerprint in enrollment.items():
                    self.db.execute("INSERT INTO enrollment(name,key_sha) VALUES(?,?)",(name,fingerprint))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK");self.close();raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT receipt FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None

    def admit(self,challenge,source_sha256,retained_predecessor):
        hex64(source_sha256)
        if not isinstance(challenge,str) or re.fullmatch(
            "[A-Za-z0-9_-]{16,128}",challenge) is None:
            raise Hold("malformed challenge")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            local=self.latest()
            if local is None:
                if retained_predecessor is not None:
                    raise Hold("retained predecessor absent from restored journal")
                seq=1;previous=GENESIS
            else:
                verify_pair_authentic(local,self.public)
                if retained_predecessor is None:
                    raise Hold("retained highwater required")
                verify_pair_authentic(retained_predecessor,self.public)
                if pair_tip(local)!=pair_tip(retained_predecessor):
                    raise Hold("historical rollback or divergent journal tip")
                seq=local["body"]["seq"]+1;previous=pair_tip(local)
            if self.db.execute("SELECT 1 FROM receipts WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("challenge already consumed")
            body={"protocol":PROTO,"seq":seq,"previous":previous,"challenge":challenge,
                  "source_sha256":source_sha256,
                  "enrollment":{n:H(pub_bytes(k)) for n,k in self.public.items()}}
            sigs={name:base64.b64encode(self.keys[name].sign(raw(body))).decode()
                  for name in sorted(self.keys)}
            pair={"body":body,"signatures":sigs}
            verify_pair(pair,self.public,retained_predecessor)
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?)",
                            (seq,challenge,pair_tip(pair),raw(pair)))
            self.db.execute("COMMIT")
            return pair
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
