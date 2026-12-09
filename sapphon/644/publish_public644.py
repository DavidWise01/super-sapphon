"""Publish one immutable signed bundle on the source repository via GitHub API.
Uses authenticated write only in publication job. No private keys published.
"""
import os
import json
import base64
import urllib.request
from pathlib import Path
repo=os.environ["GITHUB_REPOSITORY"]
branch=os.environ["GITHUB_REF_NAME"]
path="publications/sapphon644/receipt-bundle.json"
blob=Path(os.environ["BUNDLE_DIR"]).joinpath("receipt-bundle.json").read_bytes()
payload={"message":"SAPPHON-644: publish signed 641 dual-witness public receipt",
         "content":base64.b64encode(blob).decode(),
         "branch":branch}
request=urllib.request.Request(
    f"https://api.github.com/repos/{repo}/contents/{path}",
    data=json.dumps(payload).encode(),method="PUT",
    headers={"Authorization":"Bearer "+os.environ["GH_TOKEN"],
             "Accept":"application/vnd.github+json",
             "X-GitHub-Api-Version":"2022-11-28",
             "Content-Type":"application/json","User-Agent":"SAPPHON-644-publisher"})
with urllib.request.urlopen(request,timeout=40) as resp:
    out=json.load(resp)
sha=out["commit"]["sha"]
if len(sha)!=40:raise RuntimeError("GitHub commit SHA missing")
with open(os.environ["GITHUB_OUTPUT"],"a") as f:
    f.write("commit_sha="+sha+"\n")
print("PINNED_PUBLIC_COMMIT="+sha)
