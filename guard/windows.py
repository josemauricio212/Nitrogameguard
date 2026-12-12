import json
import os
import subprocess
from pathlib import Path

def ps(script, extra_env=None, timeout=30):
    if os.name != "nt":
        return {"status": "unavailable", "reason": "Windows required"}
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    prefix = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
    try:
        proc = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", prefix + script],
                              env={**os.environ, **(extra_env or {})}, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False)
        if proc.returncode:
            return {"status": "unavailable", "reason": "PowerShell command failed; check provider and permissions"}
        return {"status": "ok", "output": proc.stdout.strip()}
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "unavailable", "reason": "Provider unavailable or timed out"}

def read_events(seconds=60, limit=300):
    seconds, limit = max(1, min(int(seconds), 600)), max(1, min(int(limit), 1000))
    result = ps("""
$log = 'Microsoft-Windows-Sysmon/Operational'
$info = Get-WinEvent -ListLog $log -ErrorAction Stop
if (-not $info.IsEnabled) { throw 'Log disabled' }
try {
  $events = @(Get-WinEvent -FilterHashtable @{LogName=$log; ID=1,3,10; StartTime=(Get-Date).AddSeconds(-[int]$env:NITRO_WINDOW)} -MaxEvents ([int]$env:NITRO_LIMIT) -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() } else { throw }
}
$rows = @($events | ForEach-Object {
  $xml = [xml]$_.ToXml()
  $fields = @{}
  foreach ($d in $xml.Event.EventData.Data) {
    if ($d.Name -in @('Image','SourceImage','TargetImage','GrantedAccess','DestinationIp')) { $fields[$d.Name] = [string]$d.'#text' }
  }
  @{id=[int]$_.Id; record=[long]$_.RecordId; data=$fields}
})
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
""", {"NITRO_WINDOW": str(seconds), "NITRO_LIMIT": str(limit)})
    if result["status"] != "ok":
        return result
    try:
        rows = json.loads(result["output"])
        if not isinstance(rows, list):
            raise ValueError()
        return {"status": "ok", "events": rows, "possibly_truncated": len(rows) >= limit}
    except (ValueError, KeyError):
        return {"status": "unavailable", "reason": "Invalid event response"}
