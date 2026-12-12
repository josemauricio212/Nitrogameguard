"""Explicit file integrity comparison. No discovery, repair or automatic deletion."""
import re
import json
from pathlib import Path
from nitroguard.engine.scan import checked_file, fingerprint

MAX_FILES = 128
MAX_BYTES = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_MANIFEST = 128 * 1024
HEX = re.compile(r"^[0-9a-f]{64}$")

def paths_valid(paths):
    if not isinstance(paths,list) or not 1 <= len(paths) <= MAX_FILES:
        raise ValueError("Select 1 to 128 explicit files")
    if any(not isinstance(p,str) or not p or len(p)>4096 or not Path(p).is_absolute() for p in paths):
        raise ValueError("Absolute file paths required")
    if len(set(paths)) != len(paths):
        raise ValueError("Duplicate file")
    return paths

def inspect(path, remaining):
    p = checked_file(path)
    size = p.stat().st_size
    if size > min(MAX_BYTES,remaining):
        raise ValueError("Integrity size budget exceeded")
    r = fingerprint(p)
    if r["bytes"] != size:
        raise ValueError("File changed")
    return {"path":str(p),"bytes":size,"sha256":r["sha256"]}

def baseline(paths):
    rows, remaining = [], MAX_TOTAL
    for p in paths_valid(paths):
        r = inspect(p,remaining)
        remaining -= r["bytes"]
        rows.append(r)
    result = {"schema":1,"files":rows,"note":"Local unauthenticated baseline. Keep a separate trusted copy."}
    if len(json.dumps(result).encode("utf-8")) > MAX_MANIFEST:
        raise ValueError("Baseline too large")
    return result

def compare(m):
    if not isinstance(m,dict) or m.get("schema") != 1:
        raise ValueError("Invalid baseline")
    rows = m.get("files")
    if not isinstance(rows,list) or not 1 <= len(rows) <= MAX_FILES:
        raise ValueError("Invalid file list")
    if any(not isinstance(r,dict) or not isinstance(r.get("sha256"),str) or not HEX.fullmatch(r["sha256"]) for r in rows):
        raise ValueError("Invalid hash")
    paths = paths_valid([r.get("path") for r in rows])
    out, remaining = [], MAX_TOTAL
    for r,p in zip(rows,paths):
        try:
            current=inspect(p,remaining)
            remaining -= current["bytes"]
            state="unchanged" if current["sha256"]==r["sha256"] else "changed"
        except FileNotFoundError:
            state="missing"
        except (OSError,ValueError):
            state="inconclusive"
        out.append({"path":p,"status":state})
    return {"files":out,"note":"Comparison only. No trust verdict or repair. Baseline must be trusted."}

def load_manifest(path):
    p=checked_file(path)
    with p.open("rb") as f:
        raw=f.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST:
        raise ValueError("Baseline too large")
    return json.loads(raw.decode("utf-8-sig"))
