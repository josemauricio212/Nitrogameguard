"""ZIP metadata triage only; never extract, execute or rewrite archive members."""
import os
import stat
from pathlib import PurePosixPath, PureWindowsPath
from zipfile import ZipFile, BadZipFile
from nitroguard.engine.scan import checked_file

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_MEMBERS = 2048
MAX_EXPANDED = 512 * 1024 * 1024
MAX_RATIO = 200
ACTIVE = {".exe",".dll",".msi",".sys",".scr",".com",".bat",".cmd",".ps1",".vbs",".js",".jse",".wsf",".hta",".lnk",".url",".jar",".reg",".cpl",".ocx",".pif"}
NESTED = {".zip",".rar",".7z",".tar",".gz",".iso",".cab"}

def inspect_zip(path):
    result = {"status":"inconclusive","members":0,"active_members":0,
              "nested_members":0,"flags":[],"extracted":False,"modified":False,
              "note":"Metadata only. Not a malware scan or clearance."}
    flags = set()
    try:
        p = checked_file(path)
        if p.suffix.lower() != ".zip":
            raise ValueError("ZIP only")
        with p.open("rb") as handle:
            initial = os.fstat(handle.fileno())
            if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size > MAX_ARCHIVE:
                raise ValueError("Archive outside limits")
            with ZipFile(handle) as z:
                entries = z.infolist()
                result["members"] = len(entries)
                if len(entries) > MAX_MEMBERS:
                    flags.add("member_limit")
                else:
                    seen = set()
                    total = 0
                    for e in entries:
                        raw = e.orig_filename
                        name = raw.rstrip("/")
                        parts = name.split("/")
                        if (not name or any(not part or part in (".","..") or part.endswith((" ","."))
                            or any(c in part for c in '\\:<>|?*"\x00') or PureWindowsPath(part).is_reserved()
                            for part in parts)):
                            flags.add("unsafe_member_path")
                        folded = name.casefold()
                        if folded in seen:
                            flags.add("duplicate_member")
                        seen.add(folded)
                        kind = (e.external_attr >> 16) & 0o170000
                        if kind not in (0,stat.S_IFREG,stat.S_IFDIR):
                            flags.add("special_member")
                        if e.flag_bits & 1:
                            flags.add("encrypted_member")
                        if e.is_dir():
                            continue
                        total += e.file_size
                        if e.file_size and e.file_size > MAX_RATIO * max(e.compress_size,1):
                            flags.add("expansion_ratio_limit")
                        ext = PurePosixPath(name).suffix.lower()
                        if ext in ACTIVE:
                            result["active_members"] += 1
                        if ext in NESTED:
                            result["nested_members"] += 1
                    if total > MAX_EXPANDED:
                        flags.add("expanded_size_limit")
                    result["declared_expanded_bytes"] = total
                    if result["active_members"]:
                        flags.add("active_content_present")
                    if result["nested_members"]:
                        flags.add("nested_archive_present")
            final = os.fstat(handle.fileno())
            if (initial.st_size,initial.st_mtime_ns,initial.st_ctime_ns) != (final.st_size,final.st_mtime_ns,final.st_ctime_ns):
                flags.add("archive_changed")
        result["status"] = "review_required" if flags else "metadata_observed"
    except (OSError, ValueError, BadZipFile, NotImplementedError, UnicodeError):
        flags.add("inspection_unavailable")
        result["status"] = "inconclusive"
    result["flags"] = sorted(flags)
    return result
