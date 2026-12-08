"""SAPPHON-611: mutual TLS client for signed SAPPHON-610 checkpoint readback.

Locally validated reference. Certificate chain, hostname and exact server
certificate fingerprint are authenticated; client presents an mTLS certificate.
The returned witness/custody signatures and externally pinned predecessor
highwaters must all match. Remote independence is NOT established by this.
"""
import hashlib
import http.client
import json
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

PROTOCOL = "SAPPHON-610-external-checkpoint-challenge-v1"
PATH = "/v1/checkpoint-readback"
MAX_REPLY = 262144

class Hold(Exception):
    pass

def canon(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")

def sha(o):
    return hashlib.sha256(o if isinstance(o,bytes) else canon(o)).hexdigest()

def hex64(v):
    return isinstance(v,str) and len(v)==64 and all(c in "0123456789abcdef" for c in v)

def verify(cert,pk):
    try:
        if not isinstance(cert,dict) or set(cert)!={"body","signature"} or not hex64(pk):
            raise Hold("invalid signed certificate shape or signer")
        body=cert["body"]
        if not isinstance(body,dict):
            raise Hold("invalid signed body")
        sig=bytes.fromhex(cert["signature"])
        if len(sig)!=64:
            raise Hold("invalid signature length")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(sig,canon(body))
        return body
    except (InvalidSignature,KeyError,ValueError,TypeError) as exc:
        raise Hold("invalid signed certificate") from exc

@dataclass(frozen=True)
class Enrollment:
    endpoint: str
    tls_cert_sha256: str
    ca_path: str
    client_cert_path: str
    client_key_path: str
    witness_public: str
    verifier_public: str
    custody_public: str
    acquisition_public: str
    enrollment_digest: str
    previous_witness_tip: str
    previous_custody_tip: str
    original_tip: str
    expected_checkpoint_digest: str
    expected_ordinal: int
    timeout: float=5.0
    max_reply: int=MAX_REPLY

    def validate(self):
        u=urlsplit(self.endpoint)
        if (u.scheme!="https" or not u.hostname or u.username or u.password
            or u.query or u.fragment or u.path!=PATH or u.port is None):
            raise Hold("explicit HTTPS witness endpoint required")
        pins=[self.tls_cert_sha256,self.witness_public,self.verifier_public,
              self.custody_public,self.acquisition_public,self.enrollment_digest,
              self.previous_witness_tip,self.previous_custody_tip,
              self.original_tip,self.expected_checkpoint_digest]
        if not all(hex64(v) for v in pins):
            raise Hold("missing enrolled trust root/highwater")
        if len({self.witness_public,self.verifier_public,
                self.custody_public,self.acquisition_public})!=4:
            raise Hold("witness and related signing identities must be distinct")
        if type(self.expected_ordinal) is not int or self.expected_ordinal<1:
            raise Hold("invalid witness ordinal")
        if (not 0<self.timeout<=30 or type(self.max_reply) is not int
            or not 1024<=self.max_reply<=MAX_REPLY):
            raise Hold("invalid bounded transport limits")
        for path in (self.ca_path,self.client_cert_path,self.client_key_path):
            if not Path(path).is_file():
                raise Hold("missing CA trust or mTLS client credential")
        return u

def verify_signed_readback611(query,result,e):
    e.validate()
    q=verify(query,e.verifier_public)
    if (q.get("protocol")!=PROTOCOL or q.get("operation")!="checkpoint_readback"
        or not hex64(q.get("nonce"))
        or q.get("expected_witness_tip")!=e.previous_witness_tip
        or q.get("expected_custody_predecessor")!=e.previous_custody_tip
        or q.get("expected_original_acquisition_tip")!=e.original_tip
        or q.get("checkpoint_sha256")!=e.expected_checkpoint_digest
        or q.get("enrollment_digest")!=e.enrollment_digest):
        raise Hold("signed witness challenge differs from pinned enrollment")
    if not isinstance(result,dict) or set(result)!={"response","checkpoint","witness_tip"}:
        raise Hold("invalid readback response shape")
    rb=verify(result["response"],e.witness_public)
    c=verify(result["checkpoint"],e.custody_public)
    if (c.get("protocol")!="SAPPHON-609-signed-retained-acquisition-highwater-v1"
        or c.get("previous_custody_tip")!=e.previous_custody_tip
        or c.get("original_acquisition_tip")!=e.original_tip
        or c.get("custodian_public")!=e.custody_public
        or c.get("enrollment_digest")!=e.enrollment_digest
        or sha(result["checkpoint"])!=e.expected_checkpoint_digest):
        raise Hold("substituted original custody checkpoint")
    expected=dict(
        protocol=PROTOCOL,operation="checkpoint_readback_result",
        ordinal=e.expected_ordinal,nonce=q["nonce"],query_hash=sha(query),
        previous_witness_tip=e.previous_witness_tip,
        prior_custody_tip=e.previous_custody_tip,
        custody_tip=sha(result["checkpoint"]),
        original_acquisition_tip=e.original_tip,
        exact_checkpoint_sha256=hashlib.sha256(canon(result["checkpoint"])).hexdigest(),
        enrollment_digest=e.enrollment_digest,
        witness_public=e.witness_public)
    if rb!=expected or result["witness_tip"]!=sha(result["response"]):
        raise Hold("replayed or forked signed witness response")
    return result["witness_tip"]

def readback_https611(query,e):
    u=e.validate()
    # Authenticate the query signature before opening a connection.
    verify(query,e.verifier_public)
    ctx=ssl.create_default_context(cafile=e.ca_path)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.check_hostname=True
    ctx.load_cert_chain(certfile=e.client_cert_path,keyfile=e.client_key_path)
    conn=http.client.HTTPSConnection(u.hostname,port=u.port,context=ctx,timeout=e.timeout)
    try:
        conn.connect()
        peer=conn.sock.getpeercert(binary_form=True)
        if not peer or hashlib.sha256(peer).hexdigest()!=e.tls_cert_sha256:
            raise Hold("TLS witness certificate differs from enrolled pin")
        raw=canon(query)
        if len(raw)>e.max_reply:
            raise Hold("oversized signed witness query")
        conn.request("POST",PATH,body=raw,headers={
            "Content-Type":"application/json",
            "Accept":"application/json",
            "Content-Length":str(len(raw))})
        res=conn.getresponse()
        if res.status!=200 or res.getheader("Content-Type","").split(";")[0]!="application/json":
            raise Hold("noncanonical witness HTTP response")
        size=res.getheader("Content-Length")
        if size is not None and (not size.isdecimal() or int(size)>e.max_reply):
            raise Hold("oversized witness content length")
        data=res.read(e.max_reply+1)
        if len(data)>e.max_reply:
            raise Hold("oversized witness response")
        result=json.loads(data)
        tip=verify_signed_readback611(query,result,e)
        return result,tip
    except (OSError,ssl.SSLError,http.client.HTTPException,json.JSONDecodeError,
            ValueError) as exc:
        raise Hold("TLS transport failed or witness response malformed") from exc
    finally:
        conn.close()
