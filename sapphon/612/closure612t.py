"""SAPPHON-612T: fail-closed original witness import-closure and digest audit.

Do not recreate or interpret absent historical modules. Compute the static
transitive module dependencies actually reachable from SAPPHON-610/612 imports.
Report missing files separately from verified historical frozen source bytes.
"""
import ast
import hashlib
import json
import subprocess
import sys
from collections import defaultdict, deque
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
ENTRYPOINTS=("test_server612","server612","witness610","test_witness610")
HISTORIC={
 "succession492":"b436dae96a594c83cd2ee528869434ed458b221dfbfb6db1a82066e4b1c6571f",
 "atomic570":"41e97b9129821ed2494b694a89b7b335d369dae885c3fe12a81ec4aa4096c7ba",
 "recovery569":"5ac9ca662960155b5cd4030607e5bc8bee9c8cf9d38d69485c7234bb3a8f0a5f",
 "live566":"7e6611913cfe01535eb43340f024b47933bf422709f168b28c19e8e8727ed065"
}
def main():
    files=sorted(ROOT.glob("sapphon/**/*.py"))
    names=defaultdict(list)
    for p in files: names[p.stem].append(p)
    stdlib=sys.stdlib_module_names|{"__future__"}
    thirdparty={"cryptography","pytest","numpy","requests","hypothesis"}
    queue=deque(ENTRYPOINTS);seen=set();edges=set();missing=set()
    ambiguous={};bad_syntax=[];frozen={}
    while queue:
        name=queue.popleft()
        if name in seen:continue
        seen.add(name)
        paths=names.get(name,[])
        if not paths:
            missing.add(name)
            continue
        if len(paths)>1:
            ambiguous[name]=[p.relative_to(ROOT).as_posix() for p in paths]
            continue
        p=paths[0]
        try:tree=ast.parse(p.read_text("utf8"),filename=str(p))
        except (UnicodeError,SyntaxError) as exc:
            bad_syntax.append({"name":name,"error":str(exc)})
            continue
        for node in ast.walk(tree):
            imported=()
            if isinstance(node,ast.Import):
                imported=[a.name.split(".")[0] for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:
                imported=[node.module.split(".")[0]]
            for child in imported:
                if child in stdlib or child in thirdparty:continue
                edges.add((name,child))
                if child not in seen:queue.append(child)
    for name,expected in HISTORIC.items():
        paths=names.get(name,[])
        observed=[{"path":p.relative_to(ROOT).as_posix(),
                   "sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in paths]
        frozen[name]={"expected_sha256":expected,"observed":observed,
                      "status":"PASS" if len(observed)==1 and observed[0]["sha256"]==expected else "HOLD"}
    manifest=(ROOT/"sapphon/589/SHA256SUMS").read_text()
    manifest_provenance=all(f'{dig}  {name}.py' in manifest for name,dig in HISTORIC.items())
    result={"protocol":"SAPPHON-612T-original-witness-import-closure-v1",
            "status":"HOLD" if missing or ambiguous or bad_syntax or not manifest_provenance
                or any(v["status"]!="PASS" for v in frozen.values()) else "STATIC_PASS",
            "entrypoints":ENTRYPOINTS,"resolved_module_count":len(seen)-len(missing),
            "import_edge_count":len(edges),"missing_modules":sorted(missing),
            "ambiguous_modules":ambiguous,"syntax_errors":bad_syntax,
            "historical_manifest_matches":manifest_provenance,
            "historic_sources":frozen,
            "warning":"Static only; no native witness admission or independent custody proven."}
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if result["status"]=="STATIC_PASS" else 2
if __name__=="__main__":raise SystemExit(main())
