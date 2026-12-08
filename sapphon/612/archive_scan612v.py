"""SAPPHON-612V: bounded, safe original-source discovery in retained ZIP archives.

Never executes archive members or infers original content from filenames.
Identity is exclusively the frozen manifest SHA-256. No automatic installation.
"""
import argparse
import hashlib
import json
import re
import stat
import sys
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
MANIFEST=ROOT/"sapphon/589/SHA256SUMS"
TARGET_NAMES=("live566.py","recovery569.py")
MAX_MEMBERS=4096
MAX_SINGLE=8*1024*1024
MAX_TOTAL=64*1024*1024

class Hold(ValueError):
    pass

def expected_fingerprints(manifest=MANIFEST, names=TARGET_NAMES):
    records={}
    try:
        lines=Path(manifest).read_text("utf-8").splitlines()
        for line in lines:
            if "  " not in line:
                continue
            digest,name=line.split("  ",1)
            if name in names:
                if not re.fullmatch(r"[0-9a-f]{64}",digest):
                    raise Hold("invalid anchored historical digest")
                if name in records and records[name]!=digest:
                    raise Hold("conflicting historical manifest identity")
                records[name]=digest
    except (OSError,UnicodeError) as exc:
        raise Hold("manifest unavailable") from exc
    if set(records)!=set(names):
        raise Hold("missing original manifest anchor")
    return records

def inspect_zip(path, manifest=MANIFEST, names=TARGET_NAMES):
    expected=expected_fingerprints(manifest,names)
    matches={name:[] for name in names}
    counts={"scanned_members":0,"scanned_source_bytes":0}
    seen=set()
    try:
        with zipfile.ZipFile(path) as z:
            entries=z.infolist()
            if len(entries)>MAX_MEMBERS:
                raise Hold("archive member ceiling exceeded")
            for member in entries:
                name=member.filename
                if member.is_dir():
                    continue
                if (name.startswith("/") or "\\" in name or
                    any(segment in ("",".","..") for segment in name.split("/")) or
                    re.match(r"^[a-zA-Z]:",name)):
                    raise Hold("unsafe archive path")
                if name in seen:
                    raise Hold("duplicate archive member path")
                seen.add(name)
                unix_mode=(member.external_attr>>16)&0xffff
                if stat.S_IFMT(unix_mode)==stat.S_IFLNK:
                    raise Hold("archive symlink not allowed")
                if member.flag_bits&1:
                    raise Hold("encrypted archive not allowed")
                if member.file_size>MAX_SINGLE:
                    raise Hold("oversized archive member")
                counts["scanned_members"]+=1
                counts["scanned_source_bytes"]+=member.file_size
                if counts["scanned_source_bytes"]>MAX_TOTAL:
                    raise Hold("total archive byte ceiling exceeded")
                basename=name.rsplit("/",1)[-1]
                if basename not in expected:
                    continue
                # Bounded extraction only for relevant Python names, never execute.
                with z.open(member) as stream:
                    data=stream.read(MAX_SINGLE+1)
                if len(data)!=member.file_size:
                    raise Hold("archive member truncated or expanded")
                observed=hashlib.sha256(data).hexdigest()
                if observed==expected[basename]:
                    matches[basename].append({"member":name,"sha256":observed,
                                              "bytes":len(data)})
    except (OSError,zipfile.BadZipFile,RuntimeError,EOFError) as exc:
        raise Hold("unreadable or unsafe archive") from exc
    return dict(archive=str(path),fingerprints=expected,
                matched_originals=matches,missing_originals=[
                    name for name in names if not matches[name]],
                status="EXACT_MATCH" if all(matches.values()) else "HOLD",
                **counts)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",nargs="+",help="original local ZIP archive paths")
    ns=p.parse_args(argv)
    results=[]
    failed=False
    for path in ns.archives:
        try:
            item=inspect_zip(path)
            failed |= item["status"]=="HOLD"
        except Hold as exc:
            item=dict(archive=path,status="HOLD",reason=str(exc))
            failed=True
        results.append(item)
    print(json.dumps(results,indent=2,sort_keys=True))
    return 2 if failed else 0

if __name__=="__main__":
    raise SystemExit(main())
