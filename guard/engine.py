import hashlib
import json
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

SCAN_PS = r"""
$s = Get-MpComputerStatus -ErrorAction Stop
$start = (Get-Date)
if ($s.AMRunningMode -ne 'Normal' -or -not $s.AntivirusEnabled -or -not $s.RealTimeProtectionEnabled) { throw 'Defender unavailable' }
Start-MpScan -ScanType CustomScan -ScanPath $env:NITRO_SCAN_PATH -ErrorAction Stop
$p = $env:NITRO_SCAN_PATH.ToLowerInvariant()
$hits = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
  $_.InitialDetectionTime -ge $start -and (@($_.Resources) | Where-Object { $_ -and ($_.ToString().ToLowerInvariant() -eq $p -or $_.ToString().ToLowerInvariant() -eq ('file:_' + $p)) })
})
[ordered]@{
  AMRunningMode = [string]$s.AMRunningMode
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  AntivirusSignatureAge = [int]$s.AntivirusSignatureAge
  Detections = $hits.Count
  ThreatIds = @($hits | ForEach-Object { [long]$_.ThreatID })
} | ConvertTo-Json -Compress
"""


def interpret_scan(result):
    """Map the PowerShell result to (defender, verdict, detail). Never returns 'safe'."""
    from .health import defender_usable
    if result.get("status") != "ok":
        return "unavailable", "inconclusive", "Defender indisponível ou sem permissão para verificar."
    try:
        data = json.loads(result["output"])
    except (ValueError, KeyError, TypeError):
        return "unavailable", "inconclusive", "Resposta inválida do Defender."
    if not isinstance(data, dict):
        return "unavailable", "inconclusive", "Resposta inválida do Defender."
    if type(data.get("Detections")) is int and data["Detections"] > 0:
        return "detection_reported", "threat_detected", "O Defender registrou uma detecção associada ao caminho. Veja o Histórico de proteção."
    if not defender_usable(data):
        return "scan_requested", "inconclusive", "Defender não está ativo em tempo real ou desatualizado; resultado não confiável."
    return "scan_requested", "inconclusive", "Sem detecção correlacionada; conclusão da análise específica não comprovada. Veja o Histórico de proteção."


def scan(path):
    p = checked_file(path)
    report = fingerprint(p)
    result = ps(SCAN_PS, {"NITRO_SCAN_PATH": str(p)}, timeout=600)
    report["defender"], report["verdict"], report["note"] = interpret_scan(result)
    # The requested file may have changed or been remediated. Never discard a positive alert.
    try:
        current = fingerprint(p)
        changed = current["sha256"] != report["sha256"]
    except (OSError, ValueError):
        changed = True
    if changed:
        report["file_changed_or_removed"] = True
        if report["verdict"] != "threat_detected":
            report["verdict"] = "inconclusive"
    return report
