import hashlib
import os
import stat
from pathlib import Path
from .windows import ps

EXECUTABLE = {".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".scr", ".js", ".vbs", ".lnk"}

def checked_file(path):
    p = Path(os.path.abspath(path))
    for q in (p, *p.parents):
        st = q.lstat()
        if q.is_symlink() or getattr(st, "st_file_attributes", 0) & 1024:
            raise ValueError("Links/reparse points are not supported")
    st = p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("Only ordinary single-link files are supported")
    if ":" in str(p)[len(p.anchor):]:
        raise ValueError("Alternate streams not supported")
    return p

def fingerprint(path):
    p = checked_file(path)
    before = p.stat()
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    after = p.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise ValueError("File changed during hashing")
    flags = []
    if p.suffix.lower() in EXECUTABLE:
        flags.append("executable_or_script")
    if p.suffix.lower() in EXECUTABLE and any(s.lower() in {".pdf", ".jpg", ".png", ".txt"} for s in p.suffixes[:-1]):
        flags.append("double_extension")
    return {"sha256": h.hexdigest(), "bytes": after.st_size, "flags": flags,
            "verdict": "inconclusive"}

def scan(path):
    p = checked_file(path)
    report = fingerprint(p)
    result = ps("""
$s = Get-MpComputerStatus -ErrorAction Stop
if ($s.AMRunningMode -ne 'Normal' -or -not $s.AntivirusEnabled -or -not $s.RealTimeProtectionEnabled -or $null -eq $s.AntivirusSignatureAge -or $s.AntivirusSignatureAge -gt 2) { throw 'Defender protection unavailable or signatures stale' }
Start-MpScan -ScanType CustomScan -ScanPath $env:NITRO_SCAN_PATH -ErrorAction Stop
'Scan requested; inspect Windows Security protection history'
""", {"NITRO_SCAN_PATH": str(p)}, timeout=300)
    report["defender"] = "scan_requested" if result["status"] == "ok" else "unavailable"
    report["note"] = "No clean verdict. Defender may remediate according to its own policy; inspect Protection History."
    return report
