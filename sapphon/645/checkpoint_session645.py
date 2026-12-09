"""SAPPHON-645: first runner signs a checkpoint; second runner fetches
the public immutable source again and verifies the retained checkpoint.
No private signing key is exported to the second runner.
"""
import os,json,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from dual_highwater614 import H,raw,pub_bytes,Hold
from public_checkpoint645 import read_public,sign_checkpoint,verify_checkpoint,URL,DIGEST

out=Path(os.environ["CHECKPOINT_DIR"])
out.mkdir(parents=True,exist_ok=True)
mode=sys.argv[1]
if mode=="enroll":
    blob=read_public()
    key=Ed25519PrivateKey.generate()
    record=sign_checkpoint(key,blob)
    tip=verify_checkpoint(record,key.public_key(),blob)
    (out/"checkpoint.json").write_bytes(raw(record))
    (out/"witness.pub").write_bytes(pub_bytes(key.public_key()))
    (out/"trusted_tip.txt").write_text(tip,encoding="ascii")
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:f.write("checkpoint_tip="+tip+"\n")
    print(json.dumps({"status":"PUBLIC_FIRST_SESSION_PASS","checkpoint_tip":tip,
                      "public_sha256":DIGEST,"source_url":URL,
                      "independent_finality":"HOLD"},sort_keys=True))
elif mode=="verify":
    blob=read_public()
    record_bytes=(out/"checkpoint.json").read_bytes()
    record=json.loads(record_bytes)
    if raw(record)!=record_bytes:raise Hold("retained checkpoint not canonical")
    public=Ed25519PublicKey.from_public_bytes((out/"witness.pub").read_bytes())
    retained=(out/"trusted_tip.txt").read_text(encoding="ascii").strip()
    expected=os.environ["EXPECTED_CHECKPOINT_TIP"]
    if retained!=expected:raise Hold("checkpoint handoff does not match trusted tip")
    tip=verify_checkpoint(record,public,blob,expected)
    print(json.dumps({"status":"PUBLIC_SECOND_SESSION_PASS",
                      "checkpoint_tip":tip,"public_sha256":DIGEST,
                      "independent_finality":"HOLD"},sort_keys=True))
else:
    raise Hold("unsupported checkpoint operation")
