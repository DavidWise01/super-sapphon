"""Generate a genuine 638-641 fixture inside this GitHub Actions run.

No private signing keys are exported to the artifact.
"""
import base64
import json
import os
from pathlib import Path
from test_signed_publication641 import Custody641Tests
from dual_highwater614 import H,raw,pub_bytes

folder=Path(os.environ["BUNDLE_DIR"])
folder.mkdir(parents=True,exist_ok=True)
case=Custody641Tests("test_245_exact_signed_publication")
case.setUp()
try:
    case.ready641()
    p=case.publication.publish()
    seq,tip,pair_digest=case.p640.latest()
    row=case.p640.db.execute("SELECT record FROM paired WHERE seq=?",(seq,)).fetchone()
    pair=json.loads(row[0])
    a=case.external.latest()[3]
    b=case.b640.latest()[3]
    succession=case.s638.latest()[2]
    data={"publication.json":p["receipt"],"pair.json":pair,
          "witness_a.json":a,"witness_b.json":b,"succession.json":succession}
    for name,value in data.items():
        (folder/name).write_bytes(raw(value))
    key=lambda p:base64.b64encode(pub_bytes(p)).decode()
    m={"protocol":"SAPPHON-643-hosted-readback-v1",
       "identity":"retained-custody-635",
       "repository":os.environ["GITHUB_REPOSITORY"],
       "run_id":os.environ["GITHUB_RUN_ID"],
       "head_sha":os.environ["GITHUB_SHA"],
       "publisher_key":key(case.publication.public),
       "witness_a_key":key(case.external.public),
       "witness_b_key":key(case.b640.public),
       "succession_signer_key":key(case.s638.public),
       "succession_challenger_key":key(case.s638.challenger),
       "sha256":{n:H(raw(v)) for n,v in data.items()}}
    (folder/"manifest.json").write_bytes(raw(m))
    digest=H(raw(p["receipt"]))
    output=os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output,"a") as f:f.write("publication_digest="+digest+"\n")
    print("SAPPHON-643 committed fixture",digest)
finally:
    case.doCleanups()
