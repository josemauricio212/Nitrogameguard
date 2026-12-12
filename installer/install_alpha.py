"""Install a reviewed unsigned source archive into a new explicit directory."""
import argparse
import hashlib
import io
import os
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from zipfile import ZipFile

MAX_ARCHIVE = 32 * 1024 * 1024
MAX_FILES = 512
PREFIX = "NitroGameGuard-alpha/"

def members(z):
    out = []
    seen = set()
    total = 0
    for entry in z.infolist():
        if entry.is_dir():
            continue
        name = entry.filename
        if not name.startswith(PREFIX):
            raise ValueError("unexpected archive prefix")
        rel = name[len(PREFIX):]
        parts = rel.split("/")
        if (not rel or any(not p or p in (".","..") or p.endswith((".", " "))
            or any(c in p for c in '\\:<>|?*"') or PureWindowsPath(p).is_reserved()
            for p in parts)):
            raise ValueError("unsafe archive path")
        p = PurePosixPath(rel)
        allowed = (rel in {"README.md","INICIAR.cmd","VALIDAR.cmd","docs/readiness-01.md","docs/ARCHITECTURE.md","tests/hardware/README.md"}
            or (parts[0] in {"nitroguard","guard","tests"} and p.suffix == ".py")
            or (parts[0] == "contracts" and p.suffix in {".json",".md"}))
        kind = (entry.external_attr >> 16) & 0o170000
        if not allowed or kind not in (0,stat.S_IFREG) or rel.casefold() in seen:
            raise ValueError("unexpected or duplicate archive entry")
        seen.add(rel.casefold())
        total += entry.file_size
        if total > MAX_ARCHIVE or len(out) >= MAX_FILES:
            raise ValueError("archive exceeds limits")
        out.append((entry,parts))
    if not {"nitroguard/__main__.py","nitroguard/cli.py","iniciar.cmd"}.issubset(seen):
        raise ValueError("missing entrypoints")
    return out

def install(archive, expected, destination):
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected.lower()):
        raise ValueError("expected trusted SHA-256")
    with Path(archive).open("rb") as f:
        blob = f.read(MAX_ARCHIVE + 1)
    if len(blob)>MAX_ARCHIVE or hashlib.sha256(blob).hexdigest()!=expected.lower():
        raise ValueError("archive integrity mismatch")
    target = Path(os.path.abspath(destination))
    for p in target.parents:
        s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or getattr(s,"st_file_attributes",0)&1024:
            raise ValueError("unsupported parent directory")
    with ZipFile(io.BytesIO(blob)) as z:
        entries = members(z)
        target.mkdir(exist_ok=False)
        for entry,parts in entries:
            p = target.joinpath(*parts)
            p.parent.mkdir(parents=True,exist_ok=True)
            with p.open("xb") as f:
                f.write(z.read(entry))
    return len(entries)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Unsigned experimental source install; trusted paths only")
    p.add_argument("archive")
    p.add_argument("sha256")
    p.add_argument("destination")
    a = p.parse_args()
    try:
        count = install(a.archive,a.sha256,a.destination)
        print(f"{count} files installed. Nothing executed. Verify publisher separately.")
    except (OSError,ValueError):
        p.exit(2,"Installation failed; do not run partial output.\n")
