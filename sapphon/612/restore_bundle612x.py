"""SAPPHON-612X: source-authenticated immutable two-file restoration bundle.

No source reconstruction and no direct writes to the original 566/569 module
paths. Two verified historical source files are staged in one private directory,
fsynced, then made visible by a SINGLE same-filesystem directory rename.
A process crash before rename leaves a non-admitted staging directory.
A crash after rename leaves both files available for exact readback.
The caller must retain its own trusted SHA-256 manifest; this is NOT external
custody, an atomic transaction with Git, or a proof of hardware durability.
"""
import argparse
import fcntl
import hashlib
import json
import os
import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from admit_original612u import EXPECTED, MANIFEST

PROTO="SAPPHON-612X-two-source-immutable-bundle-v1"
MAX_BYTES=8*1024*1024

class Hold(Exception):
    pass

def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),
                       ensure_ascii=True)+"\n").encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def frozen_manifest(manifest, identities):
    if not Path(manifest).is_file() or Path(manifest).is_symlink():
        raise Hold("historical source manifest absent or symlinked")
    raw=Path(manifest).read_text("utf-8").splitlines()
    pairs=[line.split("  ",1) for line in raw if "  " in line]
    for name,(digest,_) in identities.items():
        if pairs.count([digest,name])!=1:
            raise Hold("historical source digest absent, substituted or duplicated")

def read_candidates(sources,identities):
    if set(sources)!=set(identities):
        raise Hold("both original source identities required")
    verified={}
    for name,(digest,_) in identities.items():
        p=Path(sources[name])
        if not p.is_file() or p.is_symlink():
            raise Hold("missing or symlinked original source")
        if p.stat().st_size>MAX_BYTES:
            raise Hold("unbounded original source candidate")
        data=p.read_bytes()
        if sha(data)!=digest:
            raise Hold("substituted original source bytes")
        verified[name]=data
    return verified

def identity_record(data,identities):
    return dict(protocol=PROTO,status="EXACT_SOURCE_SET",
                sources={name:dict(sha256=sha(data[name]),bytes=len(data[name]),
                      historical_path=identities[name][1])
                         for name in sorted(data)},
                authority="LOCAL-SOURCE-IDENTITY-ONLY",
                independent_custody="HOLD")

def verify_bundle(path,identities=EXPECTED,manifest=MANIFEST):
    path=Path(path)
    frozen_manifest(manifest,identities)
    if path.is_symlink() or not path.is_dir():
        raise Hold("admitted source bundle not a directory")
    expected=set(identities)|{"receipt.json"}
    if set(p.name for p in path.iterdir())!=expected:
        raise Hold("missing or extra source bundle members")
    sources={name:path/name for name in identities}
    data=read_candidates(sources,identities)
    receipt_path=path/"receipt.json"
    if receipt_path.is_symlink():
        raise Hold("substituted restoration receipt")
    expected_receipt=canonical(identity_record(data,identities))
    if receipt_path.read_bytes()!=expected_receipt:
        raise Hold("source-bundle receipt was replaced or altered")
    return identity_record(data,identities)

@contextmanager
def locked(parent):
    path=parent/".sapphon612x.lock"
    fd=os.open(path,os.O_CREAT|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd,fcntl.LOCK_UN)
        os.close(fd)

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def install_bundle(sources,destination,identities=EXPECTED,manifest=MANIFEST,
                   interrupt=None):
    frozen_manifest(manifest,identities)
    data=read_candidates(sources,identities)
    parent=Path(destination)
    if parent.is_symlink() or not parent.is_dir():
        raise Hold("destination parent not trusted")
    target=parent/"originals612x"
    with locked(parent):
        if target.exists() or target.is_symlink():
            raise Hold("original-source bundle already committed")
        temp=Path(tempfile.mkdtemp(prefix=".pending-sapphon612x-",dir=parent))
        renamed=False
        try:
            for name,raw in data.items():
                p=temp/name
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o444)
                with os.fdopen(fd,"wb") as f:
                    f.write(raw);f.flush();os.fsync(f.fileno())
            receipt=canonical(identity_record(data,identities))
            fd=os.open(temp/"receipt.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o444)
            with os.fdopen(fd,"wb") as f:
                f.write(receipt);f.flush();os.fsync(f.fileno())
            sync_dir(temp)
            if interrupt:interrupt("before_rename")
            os.rename(temp,target)
            renamed=True
            sync_dir(parent)
            if interrupt:interrupt("after_rename")
        except BaseException:
            if not renamed:
                shutil.rmtree(temp)
            raise
        result=verify_bundle(target,identities,manifest)
        return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live566",required=True)
    p.add_argument("--recovery569",required=True)
    p.add_argument("--destination",required=True,
                   help="Existing directory for immutable two-file bundle")
    p.add_argument("--verify-existing",action="store_true")
    opts=p.parse_args(argv)
    try:
        if opts.verify_existing:
            result=verify_bundle(Path(opts.destination)/"originals612x")
        else:
            result=install_bundle(
                {"live566.py":opts.live566,"recovery569.py":opts.recovery569},
                opts.destination)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (Hold,OSError,UnicodeError,ValueError) as exc:
        print(json.dumps({"status":"HOLD","reason":str(exc)}),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
