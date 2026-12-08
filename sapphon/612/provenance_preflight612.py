"""SAPPHON-612R — repository-owned dependency provenance preflight.

This audits import resolution without inventing an upstream module.
Read-only: does not edit source, produce substitute signatures, or advance custody.
"""
import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = [ROOT / "sapphon" / str(n) for n in range(589, 613)]
EXTRA = [ROOT / "sapphon" / "492"]
SCAN = TARGETS + EXTRA
THIRD_PARTY = {"cryptography", "pytest", "requests", "numpy", "cffi", "hypothesis"}
BUILTINS = set(sys.stdlib_module_names) | {"__future__"}

def tracked_python():
    proc = subprocess.run(["git", "ls-files", "-z", "--", "*.py"],
                          cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True)
    paths = [ROOT / os.fsdecode(p) for p in proc.stdout.split(b"\0") if p]
    return sorted(p for p in paths if p.is_file())

def main():
    files = tracked_python()
    all_names = {}
    for p in files:
        all_names.setdefault(p.stem, []).append(p.relative_to(ROOT).as_posix())
    tracked = set(files)
    analyzed = [p for p in files if any(p.is_relative_to(d) for d in SCAN)]
    missing = []
    damaged = []
    for p in analyzed:
        rel = p.relative_to(ROOT).as_posix()
        try:
            tree = ast.parse(p.read_text("utf-8"), filename=rel)
        except (UnicodeError, SyntaxError) as exc:
            damaged.append({"path": rel, "error": str(exc)})
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module.split(".")[0]]
            else:
                continue
            for module in modules:
                if module in BUILTINS or module in THIRD_PARTY:
                    continue
                if module not in all_names:
                    missing.append({"file": rel, "import": module})
    dedup = sorted({(x["file"], x["import"]) for x in missing})
    entries = [{
        "path": p.relative_to(ROOT).as_posix(),
        "sha256": hashlib.sha256(p.read_bytes()).hexdigest()
    } for p in analyzed]
    result = {
        "status": "HOLD" if dedup or damaged else "DEPENDENCY_STATIC_PASS",
        "note": "Static resolution only; not historical proof or runtime qualification.",
        "tracked_python_files": len(files),
        "scanned_files": len(analyzed),
        "missing_local_imports": [
            {"file": file, "import": module} for file, module in dedup],
        "syntax_or_encoding_errors": damaged,
        "source_inventory": entries,
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    if dedup or damaged:
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
