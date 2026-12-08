"""SAPPHON-612U — exact-byte historical source admission.

Does not implement, rewrite, or reconstruct live566/recovery569.
Checks recovered candidate bytes against the frozen SAPPHON-589 manifest.
Default is read-only. --install requires a prior exact verified match.
"""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
MANIFEST=ROOT/"sapphon/589/SHA256SUMS"
EXPECTED={
    "live566.py": ("7e6611913cfe01535eb43340f024b47933bf422709f168b28c19e8e8727ed065","sapphon/566/live566.py"),
    "recovery569.py": ("5ac9ca662960155b5cd4030607e5bc8bee9c8cf9d38d69485c7234bb3a8f0a5f","sapphon/569/recovery569.py")
}

def check_source(name,source):
    if name not in EXPECTED:raise ValueError("unrecognized historical source")
    digest,target=EXPECTED[name]
    if not MANIFEST.is_file():
        raise ValueError("missing frozen historical manifest")
    if f"{digest}  {name}" not in MANIFEST.read_text("utf-8").splitlines():
        raise ValueError("source digest not anchored by frozen SAPPHON-589 manifest")
    path=Path(source)
    if not path.is_file() or path.is_symlink():
        raise ValueError("source must be a regular non-symlink file")
    data=path.read_bytes()
    observed=hashlib.sha256(data).hexdigest()
    if observed!=digest:
        raise ValueError("SHA-256 mismatch: source is not exact historical bytes")
    return data,target,observed

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("name",choices=tuple(EXPECTED))
    p.add_argument("candidate")
    p.add_argument("--install",action="store_true",
                   help="Copy matching original bytes into tracked historical path")
    args=p.parse_args(argv)
    try:
        data,target,hashvalue=check_source(args.name,args.candidate)
        dest=ROOT/target
        if args.install:
            dest.parent.mkdir(parents=True,exist_ok=True)
            if dest.exists() or dest.is_symlink():
                raise ValueError("target already exists: no automatic overwrite")
            # Exclusive creation avoids overwriting any source artifact on races.
            fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
            with os.fdopen(fd,"wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
        result={"status":"VERIFIED_ORIGINAL_BYTES","name":args.name,
                "expected_sha256":hashvalue,
                "target":target,"installed":bool(args.install)}
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError) as exc:
        print(json.dumps({"status":"HOLD","name":args.name,"reason":str(exc)},
                         sort_keys=True),file=sys.stderr)
        return 2
if __name__=="__main__":
    raise SystemExit(main())
