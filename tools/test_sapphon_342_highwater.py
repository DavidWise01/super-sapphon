#!/usr/bin/env python3
"""Native SAPPHON-342 rollback/repin/append-only qualification; source-owned fixtures."""
import hashlib
import pathlib
import subprocess
import sys
import tempfile

exe, out = sys.argv[1:3]
def digest(b): return hashlib.sha256(b).hexdigest()
def run(*args, ok=True):
    p = subprocess.run([exe, *map(str,args)], capture_output=True, text=True)
    assert (p.returncode == 0) == ok, (args, p.stdout, p.stderr)
    if ok: assert "HOLD" in p.stdout
    return p.stdout

def body(n, challenge, prev, frozen):
    return f"SAPPHON341|1|sequence={n}|challenge={challenge}|previous={prev}|freeze_sha256={frozen}|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw"

def append(raw, n, challenge, frozen):
    prev = digest(raw.splitlines(keepends=True)[0]) if n == 1 else raw.decode().splitlines()[-1].split("|sha256=")[-1]
    b = body(n, challenge, prev, frozen)
    return raw + f"{b}|sha256={digest(b.encode())}\n".encode()

with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t); frozen="a"*64
    header=f"SAPPHON341REGISTRY|1|freeze_sha256={frozen}|independent_witnesses=0|quorum_authority=NONE|admission=DENY|winner=NONE|decision=HOLD|watermark=.dlw\n".encode()
    baseline=append(header,1,"b"*64,frozen)
    extended=append(baseline,2,"c"*64,frozen)
    reg=d/"registry"; receipt=d/"receipt"
    reg.write_bytes(extended)
    capture=run("capture",reg)
    lines=capture.splitlines(keepends=True)
    assert len(lines)==3 and lines[2].startswith("PIN_SHA256|")
    receipt.write_text("".join(lines[:2]))
    pin=lines[2].strip().split("|")[1]
    assert pin==digest(receipt.read_bytes())
    assert "pinned_highwater=2|local_highwater=2" in run("verify",reg,receipt,pin)
    # legitimate append-only future sequence preserves frozen prefix.
    future=append(extended,3,"d"*64,frozen)
    reg.write_bytes(future)
    assert "pinned_highwater=2|local_highwater=3" in run("verify",reg,receipt,pin)
    # whole-registry rollback is locally hash-consistent but externally pinned comparison rejects.
    reg.write_bytes(baseline)
    run("verify",reg,receipt,pin,ok=False)
    # local controller may replace receipt too; independent pin detects re-pinning.
    newer=run("capture",reg)
    receipt.write_text("".join(newer.splitlines(keepends=True)[:2]))
    run("verify",reg,receipt,pin,ok=False)
    # attacker controls local data and supplies updated digest: acceptance is source-owned, not outside custody.
    repin=digest(receipt.read_bytes())
    assert "CALLER_SUPPLIED_UNVERIFIED" in run("verify",reg,receipt,repin)
    receipt.write_text("".join(lines[:2]))
    reg.write_bytes(extended)
    # rewritten self-consistent history with same length rejects pinned historical prefix.
    rewritten=append(append(header,1,"e"*64,frozen),2,"f"*64,frozen)
    reg.write_bytes(rewritten)
    run("verify",reg,receipt,pin,ok=False)
    reg.write_bytes(extended)
    run("verify",reg,receipt,"0"*64,ok=False)
    reg.write_bytes(extended[:-1])
    run("verify",reg,receipt,pin,ok=False)
    reg.write_bytes(extended)
    receipt.write_bytes(receipt.read_bytes()[:-1])
    run("verify",reg,receipt,pin,ok=False)
    pathlib.Path(out).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(out).write_text('{"phase":"SAPPHON-342","native_negative_cases":"PASS","independent_custody":"UNVERIFIED","admission":"DENY","recovery":"HOLD"}\n')
print("SAPPHON-342 rollback, prefix replacement, controlled repin, truncation: PASS; CUSTODY HOLD")
