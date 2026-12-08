"""SAPPHON-612W: cross-archive exact-byte source acquisition evidence.

Accepts several original ZIPs because SAPPHON-566 and SAPPHON-569 may have
been published in separate archives. Does NOT install files or infer identity.
Missing, substituted or conflicting candidates keep release finality on HOLD.
"""
import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from archive_scan612v import (TARGET_NAMES, MANIFEST, Hold, inspect_zip,
                               expected_fingerprints, MAX_SINGLE)

MAX_ARCHIVES=32
MAX_ARCHIVE_FILE=128*1024*1024

def reconcile(archives,manifest=MANIFEST,names=TARGET_NAMES):
    paths=[Path(p) for p in archives]
    if not paths or len(paths)>MAX_ARCHIVES:
        raise Hold("invalid bounded archive count")
    expected=expected_fingerprints(manifest,names)
    found={n:[] for n in names}
    evidence=[]
    for path in paths:
        if not path.is_file() or path.is_symlink() or path.stat().st_size>MAX_ARCHIVE_FILE:
            raise Hold("absent, symlink or oversized archive")
        archive_sha=hashlib.sha256(path.read_bytes()).hexdigest()
        # Full archive structural and expansion audit, even if it holds no targets.
        inspected=inspect_zip(path,manifest,names)
        wrong=[]
        with zipfile.ZipFile(path) as z:
            for entry in z.infolist():
                if entry.is_dir(): continue
                basename=entry.filename.rsplit("/",1)[-1]
                if basename not in expected:continue
                if entry.file_size>MAX_SINGLE:raise Hold("oversized source")
                with z.open(entry) as f: raw=f.read(MAX_SINGLE+1)
                if len(raw)!=entry.file_size:raise Hold("truncated source")
                actual=hashlib.sha256(raw).hexdigest()
                if actual!=expected[basename]:
                    wrong.append(dict(name=basename,member=entry.filename,sha256=actual))
                else:
                    found[basename].append(dict(archive_sha256=archive_sha,
                                                archive=str(path),
                                                member=entry.filename,
                                                sha256=actual,bytes=len(raw)))
        evidence.append(dict(archive=str(path),archive_sha256=archive_sha,
                             scanned_members=inspected["scanned_members"],
                             mismatches=wrong))
    missing=[n for n in names if not found[n]]
    altered=[bad for x in evidence for bad in x["mismatches"]]
    return dict(protocol="SAPPHON-612W-multi-archive-source-identity-v1",
                status="EXACT_SOURCE_SET" if not missing and not altered else "HOLD",
                expected=expected,original_matches=found,
                missing=missing,altered_candidates=altered,
                archive_evidence=evidence,
                warning="No files installed; no original journal or remote custody qualified.")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",nargs="+")
    p.add_argument("--output",type=Path,
                   help="Optional canonical JSON evidence file, never source bytes")
    args=p.parse_args(argv)
    try:
        output=reconcile(args.archives)
    except (Hold,OSError,zipfile.BadZipFile,RuntimeError,EOFError) as exc:
        output={"protocol":"SAPPHON-612W-multi-archive-source-identity-v1",
                "status":"HOLD","error":str(exc)}
    raw=json.dumps(output,indent=2,sort_keys=True)+"\n"
    print(raw,end="")
    if args.output:
        if args.output.exists() or args.output.is_symlink():
            print("HOLD: evidence output already exists",file=sys.stderr)
            return 2
        with args.output.open("x",encoding="utf-8") as f:f.write(raw)
    return 0 if output["status"]=="EXACT_SOURCE_SET" else 2

if __name__=="__main__":
    raise SystemExit(main())
