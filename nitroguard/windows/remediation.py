"""Native Defender remediation. No manual deletion, executable patching or policy changes."""
import json
import os
from pathlib import Path
from nitroguard.windows.powershell import ps
from nitroguard.engine.scan import resource_matches, scan

CONFIRM_ALL = "REMOVE_ALL_DEFENDER_DETECTED_ACTIVE_THREATS"
EXTENSIONS = {".exe",".dll",".msi",".sys",".scr",".com"}
HISTORY_PS = r"""
$rows = @(Get-MpThreatDetection -ErrorAction Stop |
    Where-Object { $_.InitialDetectionTime -ge (Get-Date).AddHours(-1) } |
    Select-Object -First 201)
[ordered]@{Truncated=($rows.Count -ge 201); Recent=@($rows | Select-Object -First 200 |
    ForEach-Object {
        @{Resources=@($_.Resources | ForEach-Object {[string]$_});
          Status=$_.ThreatStatusID; Success=$_.ActionSuccess;
          ErrorCode=$_.ThreatStatusErrorCode; Additional=$_.AdditionalActionsBitMask}
    })} | ConvertTo-Json -Depth 5 -Compress
"""
ACTIVE_PS = r"""
$s = Get-MpComputerStatus -ErrorAction Stop
if ($s.AMRunningMode -ne 'Normal' -or -not $s.AntivirusEnabled -or -not $s.RealTimeProtectionEnabled) {throw 'Defender not active'}
$t = @(Get-MpThreat -ErrorAction Stop)
if (@($t | Where-Object { $null -eq $_.IsActive }).Count -gt 0) {throw 'Unknown threat state'}
@{Active=@($t | Where-Object { $_.IsActive -eq $true }).Count} | ConvertTo-Json -Compress
"""
REMOVE_PS = r"""
$s = Get-MpComputerStatus -ErrorAction Stop
if ($s.AMRunningMode -ne 'Normal' -or -not $s.AntivirusEnabled -or -not $s.RealTimeProtectionEnabled) {throw 'Defender not active'}
$t = @(Get-MpThreat -ErrorAction Stop)
if (@($t | Where-Object { $null -eq $_.IsActive }).Count -gt 0) {throw 'Unknown threat state'}
$n = @($t | Where-Object { $_.IsActive -eq $true }).Count
if ($n -ne [int]$env:NITRO_EXPECTED_ACTIVE -or $n -eq 0) {throw 'Active count changed'}
Remove-MpThreat -ErrorAction Stop | Out-Null
@{Requested=$true} | ConvertTo-Json -Compress
"""

def payload(result):
    if not isinstance(result,dict) or result.get("status")!="ok":
        return None
    try:
        data=json.loads(result["output"])
        return data if isinstance(data,dict) else None
    except (ValueError,KeyError,TypeError):
        return None

def history_status(result,path):
    data=payload(result)
    if not data or data.get("Truncated") is not False or not isinstance(data.get("Recent"),list):
        return "history_unavailable_or_incomplete"
    matched=[]
    for row in data["Recent"]:
        if not isinstance(row,dict):
            return "history_unavailable_or_incomplete"
        res=row.get("Resources")
        if isinstance(res,str):
            res=[res]
        if not isinstance(res,list):
            return "history_unavailable_or_incomplete"
        if any(resource_matches(r,path) for r in res):
            matched.append(row)
    if not matched:
        return "no_recent_matching_record"
    if any(r.get("Success") is not True or type(r.get("ErrorCode")) is not int
           or r["ErrorCode"]!=0 or type(r.get("Additional")) is not int
           or r["Additional"]!=0 or r.get("Status") not in (2,3,4) for r in matched):
        return "detected_review_required"
    states={r["Status"] for r in matched}
    return {2:"defender_reported_cleaned",3:"defender_reported_quarantined",4:"defender_reported_removed"}.get(next(iter(states)),"defender_reported_actions") if len(states)==1 else "defender_reported_actions"

def executable_review(path,confirm=False,scan_fn=scan,ps_fn=ps):
    """Ask native Defender to scan a selected executable; it may remediate by its policy."""
    if confirm is not True:
        raise ValueError("Explicit scan confirmation required")
    p=Path(os.path.abspath(path))
    if p.suffix.lower() not in EXTENSIONS or ":" in str(p)[len(p.anchor):]:
        raise ValueError("Select one supported executable file")
    try:
        outcome=scan_fn(p)
        verdict=outcome.get("verdict","inconclusive")
    except (OSError,ValueError):
        verdict="inconclusive"
    history=history_status(ps_fn(HISTORY_PS,timeout=60),str(p))
    return {"scan_verdict":verdict,"history_status":history,
            "execution_authorized":False,"rewritten_by_guard":False,
            "note":"Recent Defender history matches the path, not necessarily current file bytes. Review Protection History; obtain a trusted replacement if needed."}

def active_count(ps_fn=ps):
    d=payload(ps_fn(ACTIVE_PS,timeout=60))
    return d["Active"] if d and type(d.get("Active")) is int and 0<=d["Active"]<=100000 else None

def remove_active(expected_count,confirmation,ps_fn=ps):
    """Explicit machine-wide native removal, NEVER called by monitor or targeted review."""
    if confirmation!=CONFIRM_ALL or type(expected_count) is not int or not 1<=expected_count<=100000:
        raise ValueError("Confirm machine-wide removal and previously reviewed active count")
    before=active_count(ps_fn)
    if before is None or before!=expected_count:
        return {"status":"not_requested","active_before":before,"active_after":None}
    d=payload(ps_fn(REMOVE_PS,{"NITRO_EXPECTED_ACTIVE":str(expected_count)},timeout=600))
    after=active_count(ps_fn)
    return {"status":"removal_requested" if d and d.get("Requested") is True else "request_failed_or_unconfirmed",
            "active_before":before,"active_after":after,"execution_authorized":False,
            "note":"Machine-wide Defender action, not file-specific. Review Protection History and required actions; counts are not a clearance."}
