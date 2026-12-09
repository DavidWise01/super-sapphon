"""Unauthenticated HTTPS public readback from a pinned Git commit, in a fresh job."""
import os,json,urllib.request
from urllib.parse import urlsplit
from public_bundle644 import validate,REPO,PATH
from dual_highwater614 import Hold,H
repo=os.environ["GITHUB_REPOSITORY"]
if repo!=REPO:raise Hold("unexpected repository")
commit=os.environ["PUBLIC_COMMIT_SHA"]
if len(commit)!=40 or any(c not in "0123456789abcdef" for c in commit):
    raise Hold("invalid source commit pin")
url=f"https://raw.githubusercontent.com/{repo}/{commit}/{PATH}"
req=urllib.request.Request(url,headers={"User-Agent":"SAPPHON-644-public-readback","Cache-Control":"no-cache"})
with urllib.request.urlopen(req,timeout=40) as result:
    if urlsplit(result.geturl()).hostname!="raw.githubusercontent.com" or result.status!=200:
        raise Hold("public host or HTTP status substituted")
    fetched=result.read(1_000_001)
expected=os.environ["EXPECTED_PUBLIC_SHA256"]
res=validate(fetched,expected,os.environ["GITHUB_RUN_ID"],os.environ["GITHUB_SHA"],repo)
print(json.dumps({"status":"PUBLIC_COMMIT_PINNED_HTTPS_PASS",
   "source_url":url,"public_sha256":H(fetched),
   "publication_digest":res["publication_digest"],
   "independent_finality":"HOLD"},sort_keys=True))
