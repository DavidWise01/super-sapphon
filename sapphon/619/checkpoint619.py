"""SAPPHON-619: signed export publication highwater, local retained checkpoint.

Independent directory + witness signing key are CI-owned in this reference.
External custody, distributed atomicity and power-loss durability stay HOLD.
Each checkpoint pins an original SAPPHON-618 signed export and the preceding
checkpoint. Verifier retains a TRUSTED last checkpoint hash outside the store.
"""
import base64
import fcntl
import json
import os
import re
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from custody_intake615 import export_path,read_export
from dual_highwater614 import Hold,H,raw,pair_tip,pub_bytes

PROTO="SAPPHON-619-publication-checkpoint-v1"
GENESIS="0"*64

def sha64(x):
    if not isinstance(x,str) or re.fullmatch(r"[0-9a-f]{64}",x) is None:
        raise Hold("invalid pinned checkpoint hash")
    return x

def checkpoint_path(folder,identity,ordinal):
    if not isinstance(identity,str) or re.fullmatch(r"[A-Za-z0-9_-]{8,64}",identity) is None:
        raise Hold("invalid enrolled checkpoint identity")
    if type(ordinal) is not int or ordinal<1:raise Hold("invalid checkpoint ordinal")
    return Path(folder)/f"{identity}.{ordinal:012d}.checkpoint.json"

def record_hash(receipt):return H(raw(receipt))

def verify_checkpoint(record,public,identity,paired,export_bytes,expected_prev,expected_seq):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("invalid signed checkpoint record")
    body=record["body"]
    if not isinstance(body,dict) or set(body)!={"protocol","witness","witness_key",
        "ordinal","prior_checkpoint","source_tip","export_sha256"}:
        raise Hold("invalid checkpoint body")
    if body["protocol"]!=PROTO or body["witness"]!=identity or body["witness_key"]!=H(pub_bytes(public)):
        raise Hold("checkpoint enrollment mismatch")
    if type(body["ordinal"]) is not int or body["ordinal"]!=expected_seq:
        raise Hold("stale or skipped checkpoint ordinal")
    if body["prior_checkpoint"]!=sha64(expected_prev):
        raise Hold("checkpoint historical rollback or fork")
    if body["source_tip"]!=pair_tip(paired) or body["export_sha256"]!=H(export_bytes):
        raise Hold("substituted original publication")
    try:
        token=record["signature"]
        if not isinstance(token,str):raise ValueError("not base64")
        sig=base64.b64decode(token,validate=True)
        if len(sig)!=64:raise ValueError("wrong signature size")
        public.verify(sig,raw(body))
    except Exception as exc:raise Hold("checkpoint signature invalid") from exc
    return record_hash(record)

def read_checkpoint(folder,identity,ordinal,public,paired,export_bytes,prior_tip):
    path=checkpoint_path(folder,identity,ordinal)
    if path.is_symlink() or not path.is_file():raise Hold("missing retained checkpoint")
    content=path.read_bytes()
    if len(content)>8192:raise Hold("oversized checkpoint")
    try:record=json.loads(content)
    except (UnicodeError,json.JSONDecodeError) as exc:raise Hold("malformed checkpoint") from exc
    if content!=raw(record)+b"\n":raise Hold("noncanonical checkpoint bytes")
    return record,verify_checkpoint(record,public,identity,paired,export_bytes,prior_tip,ordinal)

def sync_directory(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class PublicationCheckpoint619:
    def __init__(self,folder,identity,signer,original_identity,original_folder,
                 custodian_public,original_public):
        self.folder=Path(folder)
        if not self.folder.is_dir() or self.folder.is_symlink():
            raise Hold("untrusted checkpoint storage")
        self.identity=identity
        checkpoint_path(folder,identity,1)
        self.signer=signer
        self.public=signer.public_key()
        self.original_identity=original_identity
        self.original_folder=Path(original_folder)
        self.custodian_public=custodian_public
        self.original_public=original_public
        if pub_bytes(self.public) in {pub_bytes(custodian_public),*(pub_bytes(x) for x in original_public.values())}:
            raise Hold("checkpoint signing identity not distinct")
        self.lock=self.folder/".sapphon619.lock"

    def _locked(self):
        return os.open(self.lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)

    def original(self,paired,predecessor,custody_challenge):
        seq=paired["body"]["seq"]
        record,_=read_export(self.original_folder,self.original_identity,seq,
                             self.custodian_public,paired,predecessor,
                             self.original_public,custody_challenge)
        p=export_path(self.original_folder,self.original_identity,seq)
        if p.is_symlink():raise Hold("source export symlink")
        exact=p.read_bytes()
        if exact!=raw(record)+b"\n":raise Hold("original publication bytes replaced")
        return exact

    def issue(self,paired,predecessor,custody_challenge,retained_previous=None):
        exact=self.original(paired,predecessor,custody_challenge)
        seq=paired["body"]["seq"]
        prev=GENESIS if retained_previous is None else sha64(retained_previous)
        path=checkpoint_path(self.folder,self.identity,seq)
        fd=self._locked()
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            if path.exists() or path.is_symlink():raise Hold("checkpoint already exists")
            if seq==1:
                if retained_previous is not None:raise Hold("non-genesis checkpoint cannot start here")
            else:
                if retained_previous is None:raise Hold("trusted previous checkpoint required")
                # Previous checkpoint path is verified for presence, but the caller
                # is responsible for separately pinned historical provenance.
                previous=checkpoint_path(self.folder,self.identity,seq-1)
                if previous.is_symlink() or not previous.is_file():
                    raise Hold("prior checkpoint missing")
                prior_content=previous.read_bytes()
                try:prior_record=json.loads(prior_content)
                except (UnicodeError,json.JSONDecodeError) as exc:
                    raise Hold("prior checkpoint malformed") from exc
                if prior_content!=raw(prior_record)+b"\n" or record_hash(prior_record)!=prev:
                    raise Hold("prior checkpoint does not match retained trusted tip")
                if prior_record.get("body",{}).get("ordinal")!=seq-1:
                    raise Hold("prior checkpoint ordinal mismatch")
                # Authenticate pinned signer, not only checkpoint digest.
                token=prior_record.get("signature")
                try:
                    sig=base64.b64decode(token,validate=True)
                    if len(sig)!=64:raise ValueError("short")
                    self.public.verify(sig,raw(prior_record["body"]))
                except Exception as exc:raise Hold("prior checkpoint signature invalid") from exc
            body={"protocol":PROTO,"witness":self.identity,"witness_key":H(pub_bytes(self.public)),
                  "ordinal":seq,"prior_checkpoint":prev,"source_tip":pair_tip(paired),
                  "export_sha256":H(exact)}
            record={"body":body,"signature":base64.b64encode(self.signer.sign(raw(body))).decode()}
            verify_checkpoint(record,self.public,self.identity,paired,exact,prev,seq)
            data=raw(record)+b"\n"
            tmp=self.folder/f".{path.name}.stage"
            if tmp.exists() or tmp.is_symlink():raise Hold("unresolved checkpoint stage")
            stagefd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
            with os.fdopen(stagefd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            sync_directory(self.folder)
            os.link(tmp,path,follow_symlinks=False)
            sync_directory(self.folder)
            if path.read_bytes()!=data:raise Hold("checkpoint publication mismatch")
            tmp.unlink();sync_directory(self.folder)
            return record,record_hash(record)
        finally:
            fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd)

    def audit(self,paired,predecessor,custody_challenge,retained_previous,
              trusted_current):
        exact=self.original(paired,predecessor,custody_challenge)
        seq=paired["body"]["seq"]
        prev=GENESIS if seq==1 and retained_previous is None else sha64(retained_previous)
        _,tip=read_checkpoint(self.folder,self.identity,seq,self.public,paired,exact,prev)
        if tip!=sha64(trusted_current):
            raise Hold("source-owned checkpoint rolled back or substituted")
        return {"status":"EXACT_SIGNED_CHECKPOINT","ordinal":seq,"checkpoint_tip":tip,
                "independent_operator":"HOLD"}
