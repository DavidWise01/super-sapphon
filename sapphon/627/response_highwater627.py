"""SAPPHON-627 — signed highwater for exact SAPPHON-626 response exports.

Reference custody boundary: source response export and local challenge journal
must match the signed original; a distinct signer binds response digest,
sequence and predecessor links into a create-only signed checkpoint. Audits
require a caller-retained CURRENT checkpoint digest. An absent original
response, altered source database or stale current pin causes HOLD.

All credentials and stores in CI share one administrator. This is NOT an
independent operator or a cross-store atomic transaction.
"""
import base64
import json
import os
import re
from pathlib import Path

from dual_highwater614 import Hold,H,raw,pub_bytes
from checkpoint619 import GENESIS,sha64
from custody_challenge625 import verify_response
from frozen_response626 import response_path

PROTO="SAPPHON-627-frozen-response-highwater-v1"

def checkpoint_path(folder,identity,sequence):
    if not isinstance(identity,str) or re.fullmatch(r"[A-Za-z0-9_-]{8,64}",identity) is None:
        raise Hold("invalid highwater identity")
    if type(sequence) is not int or sequence<1:
        raise Hold("invalid highwater sequence")
    return Path(folder)/f"{identity}.{sequence:012d}.highwater.json"

def original_response(folder,sequence,server_public,client_public,identity,
                      previous=GENESIS):
    path=response_path(folder,sequence)
    if path.is_symlink() or not path.is_file():
        raise Hold("original signed response export missing")
    data=path.read_bytes()
    if len(data)>8192:raise Hold("oversized response export")
    try:record=json.loads(data)
    except (ValueError,UnicodeError,TypeError) as exc:
        raise Hold("malformed original response") from exc
    if data!=raw(record)+b"\n":raise Hold("noncanonical signed response bytes")
    digest=verify_response(record,server_public,client_public,identity,
                           prior=sha64(previous))
    if record["body"]["response_sequence"]!=sequence:
        raise Hold("response export sequence mismatch")
    return record,data,digest

def verify_highwater(record,public,identity,sequence,response_digest,
                     previous_response,previous_checkpoint):
    required={"protocol","identity","signer_sha256","sequence",
              "response_sha256","previous_response","previous_checkpoint"}
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("invalid signed highwater envelope")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!=required:raise Hold("invalid highwater fields")
    if b["protocol"]!=PROTO or b["identity"]!=identity or b["signer_sha256"]!=H(pub_bytes(public)):
        raise Hold("highwater signer enrollment substituted")
    if type(b["sequence"]) is not int or b["sequence"]!=sequence:
        raise Hold("highwater sequence substituted")
    if b["response_sha256"]!=sha64(response_digest) or b["previous_response"]!=sha64(previous_response) or b["previous_checkpoint"]!=sha64(previous_checkpoint):
        raise Hold("highwater source or ancestry substituted")
    try:
        token=record["signature"]
        if not isinstance(token,str):raise ValueError("invalid signature type")
        sig=base64.b64decode(token,validate=True)
        if len(sig)!=64:raise ValueError("invalid signature length")
        public.verify(sig,raw(b))
    except Exception as exc:raise Hold("signed highwater signature invalid") from exc
    return H(raw(record))

def read_highwater(folder,identity,sequence,public,response_digest,
                   previous_response,previous_checkpoint):
    path=checkpoint_path(folder,identity,sequence)
    if path.is_symlink() or not path.is_file():raise Hold("retained highwater missing")
    data=path.read_bytes()
    if len(data)>8192:raise Hold("oversized retained highwater")
    try:record=json.loads(data)
    except (ValueError,UnicodeError,TypeError) as exc:
        raise Hold("retained highwater malformed") from exc
    if data!=raw(record)+b"\n":raise Hold("noncanonical retained highwater")
    return record,verify_highwater(record,public,identity,sequence,response_digest,
                                   previous_response,previous_checkpoint)

def dirsync(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class FrozenResponseHighwater627:
    def __init__(self,folder,identity,signer,export_folder,source_identity,
                 source_server_public,source_client_public):
        self.folder=Path(folder);self.exports=Path(export_folder)
        if self.folder.is_symlink() or not self.folder.is_dir():
            raise Hold("untrusted highwater folder")
        checkpoint_path(self.folder,identity,1)
        self.identity=identity;self.signer=signer;self.public=signer.public_key()
        self.source_identity=source_identity
        self.source_server=source_server_public;self.source_client=source_client_public
        if pub_bytes(self.public) in (pub_bytes(source_server_public),pub_bytes(source_client_public)):
            raise Hold("highwater signer must be distinct from source signers")

    def _prior(self,sequence,previous_checkpoint,previous_response):
        if sequence==1:
            if previous_checkpoint is not None or previous_response is not None:
                raise Hold("genesis must not name predecessors")
            return GENESIS,GENESIS
        if previous_checkpoint is None or previous_response is None:
            raise Hold("trusted previous checkpoint and response required")
        cp=sha64(previous_checkpoint);resp=sha64(previous_response)
        p=checkpoint_path(self.folder,self.identity,sequence-1)
        if p.is_symlink() or not p.is_file():raise Hold("prior highwater missing")
        data=p.read_bytes()
        try:record=json.loads(data)
        except (ValueError,UnicodeError,TypeError) as exc:raise Hold("prior highwater malformed") from exc
        if data!=raw(record)+b"\n" or H(raw(record))!=cp:
            raise Hold("previous trusted highwater differs")
        b=record.get("body",{})
        if not isinstance(b,dict) or b.get("identity")!=self.identity or b.get("protocol")!=PROTO or b.get("signer_sha256")!=H(pub_bytes(self.public)) or b.get("sequence")!=sequence-1 or b.get("response_sha256")!=resp:
            raise Hold("prior highwater enrollment or response differed")
        try:
            token=record["signature"]
            sig=base64.b64decode(token,validate=True)
            if len(sig)!=64:raise ValueError("length")
            self.public.verify(sig,raw(b))
        except Exception as exc:raise Hold("prior highwater signature invalid") from exc
        return cp,resp

    def issue(self,sequence,previous_checkpoint=None,previous_response=None):
        cp,prev=self._prior(sequence,previous_checkpoint,previous_response)
        record,exact,digest=original_response(self.exports,sequence,self.source_server,
                                               self.source_client,self.source_identity,prev)
        target=checkpoint_path(self.folder,self.identity,sequence)
        if target.exists() or target.is_symlink():
            raise Hold("signed checkpoint already exists")
        body={"protocol":PROTO,"identity":self.identity,
              "signer_sha256":H(pub_bytes(self.public)),"sequence":sequence,
              "response_sha256":digest,"previous_response":prev,"previous_checkpoint":cp}
        high={"body":body,"signature":base64.b64encode(self.signer.sign(raw(body))).decode()}
        tip=verify_highwater(high,self.public,self.identity,sequence,digest,prev,cp)
        data=raw(high)+b"\n"
        stage=self.folder/f".{target.name}.stage"
        if stage.exists() or stage.is_symlink():raise Hold("unresolved highwater stage")
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
        with os.fdopen(fd,"wb") as output:
            output.write(data);output.flush();os.fsync(output.fileno())
        dirsync(self.folder)
        try:os.link(stage,target,follow_symlinks=False)
        except FileExistsError as exc:raise Hold("racing highwater publication") from exc
        dirsync(self.folder)
        if target.read_bytes()!=data:raise Hold("checkpoint publication readback changed")
        stage.unlink();dirsync(self.folder)
        return {"status":"LOCAL_SIGNED_RESPONSE_HIGHWATER","sequence":sequence,
                "tip":tip,"response_sha256":digest,"independent_custody":"HOLD"}

    def audit(self,sequence,trusted_current,previous_checkpoint=None,
              previous_response=None,source_journal=None):
        # Trust the provided current pin, NEVER discover a supposedly current
        # tip from the possibly rolled-back source-controlled directory.
        current=sha64(trusted_current)
        cp,prev=self._prior(sequence,previous_checkpoint,previous_response)
        record,data,digest=original_response(self.exports,sequence,self.source_server,
                                              self.source_client,self.source_identity,prev)
        _,tip=read_highwater(self.folder,self.identity,sequence,self.public,digest,prev,cp)
        if tip!=current:raise Hold("current highwater rollback or substituted checkpoint")
        if source_journal is not None:
            row=source_journal.db.execute(
                "SELECT nonce,checkpoint,previous,digest,receipt FROM consumed WHERE seq=?",
                (sequence,)
            ).fetchone()
            if row is None or row!=(record["body"]["nonce"],record["body"]["checkpoint"],
                                    prev,digest,raw(record)):
                raise Hold("original response journal rollback or substitution")
        return {"status":"EXACT_SIGNED_RESPONSE_HIGHWATER","sequence":sequence,
                "tip":tip,"response_sha256":digest,"independent_custody":"HOLD"}
