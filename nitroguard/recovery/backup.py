"""Explicit, bounded copy/restore of selected documents. No bulk operations."""
import hashlib
import os
import re
import stat
from pathlib import Path
from nitroguard.engine.scan import checked_file

MAX_BYTES = 64 * 1024 * 1024
BLOCK = 1024 * 1024
DOCUMENTS = {".txt",".pdf",".docx",".xlsx",".pptx",".odt",".ods",".odp",".jpg",".jpeg",".png",".csv"}
HEX = re.compile(r"^[a-f0-9]{64}$")

def file_identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def destination(path):
    p=Path(os.path.abspath(path))
    if ":" in str(p)[len(p.anchor):] or p.suffix.lower() not in DOCUMENTS:
        raise ValueError("Destination must be an ordinary supported document path")
    for q in p.parents:
        st=q.lstat()
        if q.is_symlink() or getattr(st,"st_file_attributes",0)&1024 or not stat.S_ISDIR(st.st_mode):
            raise ValueError("Unsupported destination directory")
    if p.exists() or p.is_symlink():
        raise FileExistsError("Destination already exists")
    return p

def bounded_read(source, output=None):
    h=hashlib.sha256()
    before=os.fstat(source.fileno())
    if before.st_size>MAX_BYTES or not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
        raise ValueError("Unsupported source or size")
    total=0
    while True:
        b=source.read(BLOCK)
        if not b:
            break
        total+=len(b)
        if total>MAX_BYTES:
            raise ValueError("Size limit exceeded")
        h.update(b)
        if output is not None:
            output.write(b)
    if total!=before.st_size or file_identity(os.fstat(source.fileno()))!=file_identity(before):
        raise ValueError("Source changed during read")
    return h.hexdigest(),total

def copy_verified(source, target, expected=None, confirm=False):
    if not confirm:
        raise ValueError("Explicit confirmation required")
    if expected is not None and (not isinstance(expected,str) or not HEX.fullmatch(expected)):
        raise ValueError("Trusted SHA-256 required")
    src=checked_file(source)
    dst=destination(target)
    if src.suffix.lower() not in DOCUMENTS or src.suffix.lower()!=dst.suffix.lower():
        raise ValueError("Use matching supported document extensions")
    # Path metadata and handle metadata can disagree on Windows/Python 3.12.
    # Keep path/link checks above; compare stable metadata from the SAME open handle.
    # This does not eliminate path/directory substitution races in hostile folders.
    with src.open("rb") as inp:
        initial = os.fstat(inp.fileno())
        if (not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1
                or getattr(initial, "st_file_attributes", 0) & 1024):
            raise ValueError("Unsupported source handle")
        digest,size=bounded_read(inp)
        if file_identity(os.fstat(inp.fileno())) != file_identity(initial):
            raise ValueError("Source changed during verification")
        if expected is not None and digest!=expected:
            raise ValueError("Source hash differs from trusted backup record")
        inp.seek(0)
        if file_identity(os.fstat(inp.fileno())) != file_identity(initial):
            raise ValueError("Source changed before copy")
        with dst.open("xb") as out:
            copied,n=bounded_read(inp,out)
            out.flush()
            os.fsync(out.fileno())
        if (copied!=digest or n!=size
                or file_identity(os.fstat(inp.fileno())) != file_identity(initial)):
            raise ValueError("Copy verification failed; do not use destination")
    with checked_file(dst).open("rb") as out:
        verified,n=bounded_read(out)
    if verified!=digest or n!=size:
        raise ValueError("Destination verification failed; do not use destination")
    return {"status":"copy_verified","sha256":digest,"bytes":size,
            "note":"Hash comparison only; not malware clearance or an encrypted backup. Store separately."}
