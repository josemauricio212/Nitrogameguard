"""Explicit, bounded copy/restore of selected documents. No bulk operations."""
import hashlib
import os
import re
import stat
import secrets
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

def handle_path(file):
    """Check the opened handle, not a second open of its original path."""
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes
        fn=ctypes.WinDLL("kernel32",use_last_error=True).GetFinalPathNameByHandleW
        fn.argtypes=[wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD]
        fn.restype=wintypes.DWORD
        buf=ctypes.create_unicode_buffer(32768)
        n=fn(msvcrt.get_osfhandle(file.fileno()),buf,len(buf),0)
        if not n or n>=len(buf):
            raise OSError("Cannot verify handle path")
        value=buf.value
        if value.startswith("\\\\?\\UNC\\"):
            value="\\\\"+value[8:]
        elif value.startswith("\\\\?\\"):
            value=value[4:]
        return os.path.normcase(os.path.abspath(value))
    # On POSIX use descriptor identity against lstat below, with no-follow open.
    return None

def validate_handle(file, path):
    st=os.fstat(file.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or getattr(st,"st_file_attributes",0)&1024:
        raise ValueError("Unsupported file handle")
    actual=handle_path(file)
    if os.name=="nt":
        if actual!=os.path.normcase(os.path.abspath(path)):
            raise ValueError("Opened handle path changed")
    else:
        live=path.lstat()
        if (live.st_dev,live.st_ino)!=(st.st_dev,st.st_ino) or not stat.S_ISREG(live.st_mode):
            raise ValueError("Opened handle identity changed")
    # Also reject parent links after opening.
    checked_file(path)
    return st

def copy_verified(source, target, expected=None, confirm=False):
    if confirm is not True:
        raise ValueError("Explicit confirmation required")
    if expected is not None and (not isinstance(expected,str) or not HEX.fullmatch(expected)):
        raise ValueError("Trusted SHA-256 required")
    src=checked_file(source)
    dst=destination(target)
    if src.suffix.lower() not in DOCUMENTS or src.suffix.lower()!=dst.suffix.lower():
        raise ValueError("Use matching supported document extensions")
    part=dst.with_name("."+secrets.token_hex(16)+".ngg-partial")
    created=False
    partial_identity=None
    try:
        with src.open("rb") as inp:
            initial=validate_handle(inp,src)
            digest,size=bounded_read(inp)
            if file_identity(os.fstat(inp.fileno()))!=file_identity(initial):
                raise ValueError("Source changed during verification")
            if expected is not None and digest!=expected:
                raise ValueError("Source hash differs from trusted backup record")
            inp.seek(0)
            if file_identity(os.fstat(inp.fileno()))!=file_identity(initial):
                raise ValueError("Source changed before copy")
            destination(dst)
            with part.open("x+b") as out:
                created=True
                partial_identity=validate_handle(out,part)
                copied,n=bounded_read(inp,out)
                out.flush()
                os.fsync(out.fileno())
                if copied!=digest or n!=size or file_identity(os.fstat(inp.fileno()))!=file_identity(initial):
                    raise ValueError("Copy verification failed")
                out.seek(0)
                verified,n=bounded_read(out)
                if verified!=digest or n!=size:
                    raise ValueError("Destination verification failed")
                partial_identity=validate_handle(out,part)
        # Publication never overwrites an existing destination. Trusted directory
        # required; same-user hostile renames between close and publish remain possible.
        destination(dst)
        checked_file(part)
        with part.open("rb") as check:
            current=validate_handle(check,part)
            if file_identity(current)!=file_identity(partial_identity):
                raise ValueError("Partial file changed before publication")
            h,n=bounded_read(check)
            if h!=digest or n!=size:
                raise ValueError("Partial file content changed")
        if os.name=="nt":
            os.rename(part,dst)
        else:
            os.link(part,dst,follow_symlinks=False)
            part.unlink()
        created=False
        return {"status":"copy_verified","sha256":digest,"bytes":size,
                "note":"Trusted directory only; hash comparison is not malware clearance or encrypted backup."}
    finally:
        if created and partial_identity is not None:
            # Do not remove a replacement object. Windows path stat identity can
            # differ from handle identity, so compare using a fresh validated handle.
            try:
                with part.open("rb") as check:
                    now=validate_handle(check,part)
                    same=(now.st_dev,now.st_ino)==(partial_identity.st_dev,partial_identity.st_ino)
                if same:
                    part.unlink()
            except (OSError,ValueError):
                pass  # an unverified partial is never published under final name
