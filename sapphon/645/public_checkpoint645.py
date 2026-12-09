"""SAPPHON-645: cross-session pinned public-source checkpoint qualification.

Pins SAPPHON-644's previously observed commit + SHA-256 literally, rather
than trusting an untrusted response manifest or the mutable main branch.
The 645 authority signs a monotonic observation record. Distinct CI jobs
check the public HTTPS source and exact signed checkpoint. This is NOT a
separately operated custodian: both CI jobs, and their key distribution, are
inside the same GitHub trust domain.
"""
import base64
import json
from urllib.parse import urlsplit
import urllib.request
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from public_bundle644 import validate

REPO="DavidWise01/super-sapphon"
COMMIT="7aa5710036699b4649cdd334c6ecbf11e30741bf"
DIGEST="3af4c508095e5e2a2f0d81a1054035121c779c2f088eb23ceddc6d39d949f4ab"
RUN="48426724206"
HEAD="41aec340e7f4d8e8f6a4f1c99a725261efc72be7"
PATH="publications/sapphon644/receipt-bundle.json"
URL="https://raw.githubusercontent.com/"+REPO+"/"+COMMIT+"/"+PATH
DOMAIN="SAPPHON-645-public-source-checkpoint-v1"
FIELDS={"domain","sequence","source_commit","source_url","source_sha256",
        "publication_digest","predecessor","observer_sha"}

def validate_source(blob,source_url=URL,source_commit=COMMIT,source_sha256=DIGEST):
    if (source_url,source_commit,source_sha256)!=(URL,COMMIT,DIGEST):
        raise Hold("source pin substitution or competing commit")
    result=validate(blob,DIGEST,RUN,HEAD,REPO)
    return result["publication_digest"]

def read_public():
    req=urllib.request.Request(URL,headers={"User-Agent":"SAPPHON-645-public-witness",
                                             "Cache-Control":"no-cache"})
    opener=urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
    with opener.open(req,timeout=45) as resp:
        if resp.status!=200 or resp.geturl()!=URL or urlsplit(resp.geturl()).hostname!="raw.githubusercontent.com":
            raise Hold("untrusted public HTTPS source")
        data=resp.read(1_000_001)
    validate_source(data)
    return data

def sign_checkpoint(key,blob,predecessor=GENESIS,sequence=1):
    if type(sequence) is not int or sequence!=1 or predecessor!=GENESIS:
        raise Hold("checkpoint not an exact genesis successor")
    publication_digest=validate_source(blob)
    body={"domain":DOMAIN,"sequence":sequence,"source_commit":COMMIT,
          "source_url":URL,"source_sha256":DIGEST,
          "publication_digest":publication_digest,
          "predecessor":predecessor,
          "observer_sha":H(pub_bytes(key.public_key()))}
    return {"body":body,"signature":base64.b64encode(key.sign(raw(body))).decode()}

def verify_checkpoint(record,public,blob,expected_checkpoint_digest=None):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("authenticated checkpoint required")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!=FIELDS or b["domain"]!=DOMAIN:
        raise Hold("checkpoint fields invalid")
    if (b["sequence"],b["predecessor"])!=(1,GENESIS):
        raise Hold("checkpoint rollback or successor gap")
    if (b["source_commit"],b["source_url"],b["source_sha256"])!=(COMMIT,URL,DIGEST):
        raise Hold("competing public source checkpoint")
    if b["observer_sha"]!=H(pub_bytes(public)):
        raise Hold("checkpoint signing key substituted")
    if b["publication_digest"]!=validate_source(blob):
        raise Hold("published ancestry conflicts with checkpoint")
    try:
        token=base64.b64decode(record["signature"],validate=True)
        if len(token)!=64:raise ValueError("bad signature length")
        public.verify(token,raw(b))
    except Exception as exc:raise Hold("checkpoint signature invalid") from exc
    tip=H(raw(record))
    if expected_checkpoint_digest is not None and tip!=expected_checkpoint_digest:
        raise Hold("retained checkpoint digest rollback")
    return tip
