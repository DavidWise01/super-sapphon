"""SAPPHON-612Y: verified original-source Git publication plan, no network writes.

Requires an exact authenticated SAPPHON-612X two-original bundle.
Derives canonical git blob SHA-1 and SHA-256, binds tracked source path and
a frozen manifest; never overwrites a repository file or claims remote readback.
"""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from restore_bundle612x import (Hold, EXPECTED, MANIFEST, canonical,
                                 verify_bundle, read_candidates, frozen_manifest)

PROTO="SAPPHON-612Y-original-source-git-publication-plan-v1"

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\x00"+raw).hexdigest()

def create_plan(bundle, identities=EXPECTED, manifest=MANIFEST):
    verified=verify_bundle(bundle,identities,manifest)
    found={name:Path(bundle)/name for name in identities}
    data=read_candidates(found,identities)
    records=[]
    for name in sorted(data):
        raw=data[name]
        desired=identities[name][1]
        if (Path(desired).is_absolute() or
            ".." in Path(desired).parts or
            not desired.startswith("sapphon/") or
            Path(desired).name!=name):
            raise Hold("unsafe source publication target")
        records.append({"source_name":name,"target_path":desired,
                        "bytes":len(raw),
                        "sha256":hashlib.sha256(raw).hexdigest(),
                        "git_blob_sha1":git_blob(raw)})
    if len({x["target_path"] for x in records})!=len(records):
        raise Hold("overlapping original publication targets")
    return {"protocol":PROTO,"status":"PLAN_VERIFIED_NO_PUBLICATION",
            "original_bundle_protocol":verified["protocol"],
            "entries":records,"independent_custody":"HOLD",
            "remote_git_commit":"NOT_ATTEMPTED",
            "warning":"This is only a local, SHA-pinned publication plan. Re-fetch Git blobs after explicit publication."}

def verify_remote_readback(plan, git_objects):
    """Pure comparison with externally obtained blob bytes, not a network fetch.

    This must only be used after obtaining authenticated readback bytes from
    the actual published GitHub repository and its exact historical paths.
    """
    if plan.get("status")!="PLAN_VERIFIED_NO_PUBLICATION":
        raise Hold("unverified publication plan")
    expected={record["target_path"]:record for record in plan["entries"]}
    if set(git_objects)!=set(expected):
        raise Hold("missing or substituted remote Git paths")
    for path,info in expected.items():
        raw=git_objects[path]
        if not isinstance(raw,bytes):
            raise Hold("remote readback must be source bytes")
        if (hashlib.sha256(raw).hexdigest()!=info["sha256"] or
            git_blob(raw)!=info["git_blob_sha1"] or len(raw)!=info["bytes"]):
            raise Hold("remote blob differs from admitted original source")
    return {"status":"EXACT_GIT_BLOB_BYTES","paths":sorted(expected),
            "note":"Caller must authenticate actual GitHub transport and commit ancestry."}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle",type=Path,required=True,
                   help="Existing originals612x directory created from authenticated originals")
    p.add_argument("--output",type=Path,
                   help="Create-only local JSON publication plan; does not publish source")
    ns=p.parse_args(argv)
    try:
        plan=create_plan(ns.bundle)
        payload=canonical(plan)
        if ns.output:
            if ns.output.is_symlink():
                raise Hold("output cannot be symlink")
            fd=os.open(ns.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o444)
            with os.fdopen(fd,"wb") as f:
                f.write(payload);f.flush();os.fsync(f.fileno())
        sys.stdout.buffer.write(payload)
        return 0
    except (Hold,OSError,ValueError,UnicodeError) as exc:
        print(json.dumps({"status":"HOLD","error":str(exc)},sort_keys=True),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
