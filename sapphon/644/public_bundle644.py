"""SAPPHON-644: verify pinned public HTTPS bundle after independent job fetch.

A signed source bundle is byte-pinned to a Git commit, path, repository and
expected digest. Actual network retrieval is in fetch_public644.py. This is
not proof of an independent operator or an archival permanence guarantee.
"""
import base64
from dual_highwater614 import H,Hold,raw
from hosted_bundle643 import verify_bundle,FILES

DOMAIN="SAPPHON-644-public-source-v1"
PATH="publications/sapphon644/receipt-bundle.json"
REPO="DavidWise01/super-sapphon"

def pack(files):
    if set(files)!=set(FILES):raise Hold("missing public bundle member")
    body={"protocol":DOMAIN,"files":{
        name:base64.b64encode(files[name]).decode("ascii") for name in FILES}}
    return raw(body)

def unpack(data):
    import json
    if not isinstance(data,bytes) or len(data)>1_000_000:raise Hold("public bundle invalid size")
    try:body=json.loads(data)
    except (ValueError,TypeError) as exc:raise Hold("public bundle malformed") from exc
    if raw(body)!=data or set(body)!={"protocol","files"} or body["protocol"]!=DOMAIN:
        raise Hold("public bundle schema invalid")
    if not isinstance(body["files"],dict) or set(body["files"])!=set(FILES):
        raise Hold("public bundle member missing")
    files={}
    for name,encoded in body["files"].items():
        try:decoded=base64.b64decode(encoded,validate=True)
        except (TypeError,ValueError) as exc:raise Hold("public bundle base64 invalid") from exc
        if len(decoded)>1_048_576:raise Hold("public bundle member too big")
        files[name]=decoded
    return files

def validate(data,expected_sha256,run_id,head_sha,repo=REPO):
    if not isinstance(expected_sha256,str) or len(expected_sha256)!=64:
        raise Hold("trusted public digest required")
    if H(data)!=expected_sha256:
        raise Hold("public source pinned digest mismatch")
    return verify_bundle(unpack(data),expected_publication_digest=
          __import__("json").loads(unpack(data)["manifest.json"])["sha256"]["publication.json"],
          expected_run_id=run_id,expected_sha=head_sha,expected_repo=repo)
