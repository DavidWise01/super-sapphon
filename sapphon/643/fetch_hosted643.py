"""Retrieve a GitHub-hosted artifact over HTTPS, validate origin and its exact
signed 638-641 ancestry, then fail closed on any discrepancy.

GitHub Actions is one administrative domain; this is not independent finality.
"""
import io
import os
import sys
import json
import zipfile
import urllib.request
import urllib.error
from urllib.parse import urlparse
from dual_highwater614 import Hold
from hosted_bundle643 import verify_bundle,FILES

repo=os.environ["GITHUB_REPOSITORY"]
run_id=os.environ["GITHUB_RUN_ID"]
sha=os.environ["GITHUB_SHA"]
token=os.environ["GH_TOKEN"]
artifact_id=os.environ["ARTIFACT_ID"]
digest=os.environ["EXPECTED_PUBLICATION_DIGEST"]
base=f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}"

def headers():
    return {"Authorization":"Bearer "+token,
            "Accept":"application/vnd.github+json",
            "X-GitHub-Api-Version":"2022-11-28",
            "User-Agent":"SAPPHON-643-hosted-verifier"}

class RedirectPolicy(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urlparse(newurl)
        h=u.hostname or ""
        # The GitHub API currently redirects archive downloads to signed
        # GitHub Actions storage. Never transmit the API bearer token there.
        valid=(h.endswith(".blob.core.windows.net") or
               h.endswith(".actions.githubusercontent.com") or
               h.endswith(".githubusercontent.com") or
               h in ("objects.githubusercontent.com","pipelines.actions.githubusercontent.com"))
        if u.scheme!="https" or not valid:
            raise Hold("untrusted GitHub artifact redirect")
        return urllib.request.Request(newurl,headers={"User-Agent":"SAPPHON-643-hosted-verifier"})

opener=urllib.request.build_opener(RedirectPolicy())
def api_get(url):
    req=urllib.request.Request(url,headers=headers())
    with opener.open(req,timeout=35) as result:
        return result.read()

metadata=json.loads(api_get(base))
if str(metadata.get("id"))!=artifact_id or metadata.get("name")!="sapphon643-signed-publication":
    raise Hold("wrong artifact identity")
if metadata.get("expired"):
    raise Hold("hosted artifact expired")
if str(metadata.get("workflow_run",{}).get("id"))!=run_id:
    raise Hold("artifact not from current workflow run")
if metadata.get("workflow_run",{}).get("head_sha")!=sha:
    raise Hold("artifact commit identity mismatch")
blob=api_get(base+"/zip")
with zipfile.ZipFile(io.BytesIO(blob)) as z:
    names=z.namelist()
    if sorted(names)!=sorted(FILES):
        raise Hold("hosted archive member substitution")
    extracted={}
    for n in names:
        if z.getinfo(n).file_size>1_048_576:
            raise Hold("oversized hosted artifact member")
        extracted[n]=z.read(n)
result=verify_bundle(extracted,digest,run_id,sha,repo)
print(json.dumps(result,sort_keys=True))
