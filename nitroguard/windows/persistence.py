"""Read-only, bounded inventory; send only hashed identifiers and values."""
import json
from nitroguard.windows.powershell import ps
from nitroguard.shields.persistence import CATEGORIES, valid_inventory

INVENTORY_PS = r"""
function HashText([string]$value) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($value)))).Replace('-','').ToLowerInvariant() }
  finally { $sha.Dispose() }
}
function AddItem($table, [string]$key, [string]$value) {
  if ($table.Count -ge 4096) { throw 'inventory limit' }
  $table[(HashText $key)] = HashText $value
}
$o = @{run=$null; tasks=$null; services=$null; startup=$null}
try {
  $t = @{}
  foreach ($h in @('HKCU','HKLM')) {
    foreach ($sub in @('Software\Microsoft\Windows\CurrentVersion\Run','Software\Microsoft\Windows\CurrentVersion\RunOnce','Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
      $path = $h + ':\' + $sub
      try { $k = Get-Item -LiteralPath $path -ErrorAction Stop }
      catch [System.Management.Automation.ItemNotFoundException] { continue }
      foreach ($n in $k.GetValueNames()) {
        AddItem $t ($path + '\' + $n) ([string]$k.GetValue($n))
      }
    }
  }
  $o.run = $t
} catch {}
try {
  $t = @{}
  foreach ($task in (Get-ScheduledTask -ErrorAction Stop)) {
    AddItem $t ($task.TaskPath + $task.TaskName) ((@($task.Actions | ForEach-Object { [string]$_.Execute }) -join '|'))
  }
  $o.tasks = $t
} catch {}
try {
  $t = @{}
  foreach ($svc in (Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
    AddItem $t $svc.Name ([string]$svc.PathName)
  }
  $o.services = $t
} catch {}
try {
  $t = @{}
  foreach ($folder in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    if (-not $folder) { throw 'startup location unavailable' }
    foreach ($f in (Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop)) {
      AddItem $t $f.FullName ($f.Length.ToString() + ':' + $f.LastWriteTimeUtc.Ticks)
    }
  }
  $o.startup = $t
} catch {}
ConvertTo-Json -InputObject $o -Depth 5 -Compress
"""

def inventory(ps_fn=ps):
    result = ps_fn(INVENTORY_PS, timeout=40)
    try:
        data = json.loads(result["output"]) if result.get("status") == "ok" else {}
        if not isinstance(data, dict):
            data = {}
    except (ValueError, KeyError, TypeError):
        data = {}
    return {k: data.get(k) if valid_inventory(data.get(k)) else None for k in CATEGORIES}
