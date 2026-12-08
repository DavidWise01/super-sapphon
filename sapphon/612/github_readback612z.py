"""SAPPHON-612Z — authenticated actual GitHub source-byte readback.

Read-only, pinned to an explicit commit SHA and frozen 589 manifest.
Requires GITHUB_TOKEN for GitHub REST calls; fails closed for any mismatch.
HTTP JSON is untrusted until exact byte SHA-256 and Git blob SHA-1 agree.
This establishes same-repository transport and exact bytes, NOT independent
operator custody, cross-session highwater, or SAPPHON-610/612 finality.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

OWNER="DavidWise01"
REPO="super-sapphon"
SOURCES={
    "sapphon/492/succession492.py":"b436dae96a594c83cd2ee528869434ed458b221dfbfb6db1a82066e4b1c6571f",
    "sapphon/570/atomic570.py":"41e97b9129821ed2494b694a89b7b335d369dae885c3fe12a81ec4aa4096c7ba",
}
MANIFEST_PATH="sapphon/589/SHA256SUMS"
MAX_SOURCE=1024*1024
MAX_JSON=3*1024*1024
PROTO="SAPPHON-612Z-remote-github-original-byte-readback-v1"

class Hold(ValueError):
    pass

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()

def check_hex(s,n):
    if not isinstance(s,str) or re.fullmatch(r"[a-f0-9]{%d}"%n,s) is None:
        raise Hold("invalid pinned hex identifier")
    return s

def decode_content(record,limit=MAX_SOURCE):
    if not isinstance(record,dict) or record.get("encoding")!="base64":
        raise Hold("GitHub content encoding absent or changed")
    content=record.get("content")
    if not isinstance(content,str) or len(content)>2*limit+32:
        raise Hold("encoded source exceeds bound")
    try:
        raw=base64.b64decode(content,validate=False)
    except (ValueError,TypeError) as exc:
        raise Hold("malformed source base64") from exc
    if len(raw)>limit or record.get("size")!=len(raw):
        raise Hold("source size mismatch")
    # Ensure the permissive GitHub line-folded wire form is still canonical.
    if base64.b64encode(raw).decode()!= "".join(content.split()):
        raise Hold("noncanonical source base64")
    return raw

def check_record(record,expected_sha256):
    raw=decode_content(record)
    if hashlib.sha256(raw).hexdigest()!=check_hex(expected_sha256,64):
        raise Hold("frozen historical SHA256 mismatch")
    blob=git_blob(raw)
    if record.get("sha")!=blob or record.get("type")!="file":
        raise Hold("GitHub path blob identity mismatch")
    return raw,blob

def check_manifest(raw):
    try: entries=raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:raise Hold("malformed historical manifest") from exc
    for path,digest in SOURCES.items():
        if entries.count(digest+"  "+path.rsplit("/",1)[-1])!=1:
            raise Hold("frozen original manifest missing or conflicting")
    return True

def request_json(url,token):
    if not isinstance(token,str) or not token.strip():
        raise Hold("no authenticated GitHub API bearer token")
    req=urllib.request.Request(url,headers={
        "Accept":"application/vnd.github+json",
        "Authorization":"Bearer "+token,
        "X-GitHub-Api-Version":"2022-11-28",
        "User-Agent":"sapphon-612z-read-only"})
    try:
        with urllib.request.urlopen(req,timeout=20) as response:
            if response.status!=200:
                raise Hold("non-200 GitHub API response")
            raw=response.read(MAX_JSON+1)
            if len(raw)>MAX_JSON:
                raise Hold("GitHub API response exceeds bound")
            return json.loads(raw)
    except (urllib.error.URLError,UnicodeError,json.JSONDecodeError,TimeoutError) as exc:
        raise Hold("GitHub API readback unavailable or malformed") from exc

def remote_readback(commit,token,fetch=request_json):
    commit=check_hex(commit,40)
    root=f"https://api.github.com/repos/{OWNER}/{REPO}"
    commit_record=fetch(f"{root}/commits/{commit}",token)
    if commit_record.get("sha")!=commit:
        raise Hold("remote commit identity mismatch")
    path_records={}
    for path,digest in [(MANIFEST_PATH,None),*SOURCES.items()]:
        url=f"{root}/contents/{urllib.parse.quote(path,safe='/')}?ref={commit}"
        record=fetch(url,token)
        if record.get("path")!=path:
            raise Hold("GitHub repository path substitution")
        if digest is None:
            manifest_raw=decode_content(record)
            if record.get("type")!="file" or record.get("sha")!=git_blob(manifest_raw):
                raise Hold("manifest blob mismatch")
        else:
            raw,blob=check_record(record,digest)
            path_records[path]={"sha256":hashlib.sha256(raw).hexdigest(),
                                "git_blob_sha1":blob,"bytes":len(raw)}
            blob_record=fetch(f"{root}/git/blobs/{blob}",token)
            if blob_record.get("sha")!=blob:
                raise Hold("remote Git blob endpoint mismatch")
            blob_raw=decode_content(blob_record)
            if blob_raw!=raw:
                raise Hold("path and independent Git blob API bytes differ")
    check_manifest(manifest_raw)
    return {
        "protocol":PROTO,"status":"AUTHENTICATED_SAME_REPO_BYTE_PARITY",
        "repository":OWNER+"/"+REPO,"commit_sha":commit,
        "manifest_sha256":hashlib.sha256(manifest_raw).hexdigest(),
        "sources":path_records,
        "independent_custody":"HOLD",
        "original_566_569":"NOT_RECOVERED",
        "witness_integration":"HOLD",
    }

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--commit",required=True,help="Full pinned 40-digit commit SHA")
    args=p.parse_args(argv)
    try:
        out=remote_readback(args.commit,os.environ.get("GITHUB_TOKEN",""))
        print(json.dumps(out,sort_keys=True,indent=2))
        return 0
    except (Hold,TypeError,AttributeError,KeyError) as exc:
        print(json.dumps({"protocol":PROTO,"status":"HOLD","reason":str(exc)},
                         sort_keys=True),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
