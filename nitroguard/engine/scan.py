import hashlib
import json
import os
import stat
import uuid
from pathlib import Path
from nitroguard.windows.powershell import ps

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

SCAN_PS = r"""
$s = Get-MpComputerStatus -ErrorAction Stop
if ($s.AMRunningMode -ne 'Normal' -or -not $s.AntivirusEnabled -or -not $s.RealTimeProtectionEnabled) { throw 'Defender unavailable' }
# Window starts when the file was last written (a real-time detection at download time counts),
# but never more than one hour back.
$f = Get-Item -LiteralPath $env:NITRO_SCAN_PATH -ErrorAction Stop
$start = $f.LastWriteTime.AddSeconds(-5)
if ($start -lt (Get-Date).AddHours(-1)) { $start = (Get-Date).AddHours(-1) }
Start-MpScan -ScanType CustomScan -ScanPath $env:NITRO_SCAN_PATH -ErrorAction Stop
$recent = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $start } | Select-Object -First 200)
[ordered]@{
  AMRunningMode = [string]$s.AMRunningMode
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  AntivirusSignatureAge = [int]$s.AntivirusSignatureAge
  Recent = @($recent | ForEach-Object { @{ DetectionID = [string]$_.DetectionID; ThreatID = [long]$_.ThreatID; Resources = @($_.Resources | ForEach-Object { [string]$_ }) } })
} | ConvertTo-Json -Compress -Depth 5
"""

# Query used when the file can no longer be read: real-time protection usually blocks or removes
# a detected file before we get to hash it (seen on the Windows VM test, VM-TEST-01).
DETECTIONS_PS = r"""
$since = (Get-Date).AddHours(-1)
$recent = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | Select-Object -First 200)
[ordered]@{
  Recent = @($recent | ForEach-Object { @{ DetectionID = [string]$_.DetectionID; ThreatID = [long]$_.ThreatID; Resources = @($_.Resources | ForEach-Object { [string]$_ }) } })
} | ConvertTo-Json -Compress -Depth 5
"""

RESOURCE_PREFIXES = ("file:_", "containerfile:_")


def resource_matches(resource, path):
    """True if a Defender resource string refers to path or to something inside it.

    Covers the plain path, 'file:_<path>', 'containerfile:_<path>' and archive
    members written as '<path>->inner.exe' (K2 in the Claude audit).
    """
    if not isinstance(resource, str) or not path:
        return False
    r = resource.strip().lower()
    for prefix in RESOURCE_PREFIXES:
        if r.startswith(prefix):
            r = r[len(prefix):]
            break
    p = str(path).strip().lower()
    if r.startswith("\\\\?\\"):
        r = r[4:]
    if p.startswith("\\\\?\\"):
        p = p[4:]
    return r == p or r.startswith(p + "->")


def count_matches(data, path):
    recent = data.get("Recent")
    if recent is None:
        return None
    if isinstance(recent, dict):  # ConvertTo-Json unwraps single-item arrays
        recent = [recent]
    if not isinstance(recent, list):
        return None
    n = 0
    for item in recent:
        res = item.get("Resources") if isinstance(item, dict) else None
        if isinstance(res, str):
            res = [res]
        if isinstance(res, list) and any(resource_matches(x, path) for x in res):
            n += 1
    return n


def detection_ids(result, path):
    """Stable native detection GUIDs associated with the resource."""
    if result.get("status") != "ok":
        return []
    try:
        data=json.loads(result["output"])
        recent=data.get("Recent",[])
        if isinstance(recent,dict):
            recent=[recent]
        ids=set()
        for row in recent[:200]:
            resources=row.get("Resources",[])
            if isinstance(resources,str):
                resources=[resources]
            if any(resource_matches(x,path) for x in resources):
                try:
                    ident=uuid.UUID(row.get("DetectionID",""))
                    if ident.int:
                        ids.add(str(ident))
                except (ValueError,TypeError,AttributeError):
                    pass
        return sorted(ids)
    except (ValueError,KeyError,TypeError,AttributeError):
        return []


def interpret_scan(result, path=None):
    """Map the PowerShell result to (defender, verdict, detail). Never returns 'safe'."""
    from nitroguard.windows.health import defender_usable
    if result.get("status") != "ok":
        return "unavailable", "inconclusive", "Defender indisponível ou sem permissão para verificar."
    try:
        data = json.loads(result["output"])
    except (ValueError, KeyError, TypeError):
        return "unavailable", "inconclusive", "Resposta inválida do Defender."
    if not isinstance(data, dict):
        return "unavailable", "inconclusive", "Resposta inválida do Defender."
    detections = data.get("Detections")
    if type(detections) is not int:
        detections = count_matches(data, path) if path is not None else None
    if type(detections) is int and detections > 0:
        return "detection_reported", "threat_detected", "O Defender registrou uma detecção associada ao arquivo (ou a algo dentro dele). Veja o Histórico de proteção."
    if not defender_usable(data):
        return "scan_requested", "inconclusive", "Defender não está ativo em tempo real ou desatualizado; resultado não confiável."
    if type(detections) is not int:
        return "scan_requested", "inconclusive", "Resposta do Defender sem dados de detecção; resultado não confiável."
    # K1: Defender usable, no correlated detection. Still not proof the scan finished: say so,
    # but do not raise a warning for every legitimate download.
    return "scan_requested", "no_detection_unconfirmed", "Sem detecção do Defender. A conclusão da análise não é comprovada e isso não garante que o arquivo é seguro."


def recent_detections_for(path, ps_fn=None):
    """Detections from the last hour that name this path. None = could not ask the Defender."""
    result = (ps_fn or ps)(DETECTIONS_PS, timeout=60)
    if result.get("status") != "ok":
        return None
    try:
        data = json.loads(result["output"])
    except (ValueError, KeyError, TypeError):
        return None
    return count_matches(data, os.path.abspath(str(path))) if isinstance(data, dict) else None


BLOCKED_NOTE = ("O Defender detectou uma ameaça neste arquivo e bloqueou ou removeu o acesso a ele. "
                "Veja Segurança do Windows > Histórico de proteção.")


def blocked_report(path, ps_fn=None):
    """Report for a file we cannot read; threat only if the Defender actually names it."""
    result=(ps_fn or ps)(DETECTIONS_PS,timeout=60)
    try:
        data=json.loads(result["output"]) if result.get("status")=="ok" else {}
        n=count_matches(data,os.path.abspath(str(path))) if isinstance(data,dict) else None
    except (ValueError,KeyError,TypeError):
        n=None
    if n:
        return {"verdict": "threat_detected", "defender": "blocked_by_defender", "note": BLOCKED_NOTE,
                "sha256": None, "flags": [], "detection_ids":detection_ids(result,os.path.abspath(str(path)))}
    return None


def scan(path):
    try:
        p = checked_file(path)
        report = fingerprint(p)
    except (OSError, ValueError):
        blocked = blocked_report(path)
        if blocked:
            return blocked
        raise
    result = ps(SCAN_PS, {"NITRO_SCAN_PATH": str(p)}, timeout=600)
    report["defender"], report["verdict"], report["note"] = interpret_scan(result, p)
    report["detection_ids"] = detection_ids(result,p)
    # The requested file may have changed or been remediated. Never discard a positive alert.
    try:
        current = fingerprint(p)
        changed = current["sha256"] != report["sha256"]
    except (OSError, ValueError):
        changed = True
    if changed:
        report["file_changed_or_removed"] = True
        if report["verdict"] != "threat_detected":
            blocked = blocked_report(p)
            if blocked:
                report.update({k: blocked[k] for k in ("verdict", "defender", "note", "detection_ids")})
            else:
                report["verdict"] = "inconclusive"
    return report
