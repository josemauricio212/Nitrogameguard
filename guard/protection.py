"""Read-only Windows security posture and incident guidance."""
import json
from .windows import ps

def query(script):
    r = ps(script)
    if r.get("status") != "ok":
        return {"status":"unavailable","reason":r.get("reason","Provider unavailable")}
    try:
        d = json.loads(r["output"])
        if not isinstance(d, dict):
            raise ValueError()
        return {"status":"observed","data":d}
    except (ValueError, KeyError):
        return {"status":"unavailable","reason":"Invalid provider response"}

def health():
    return query("""
$s = Get-MpComputerStatus
@{mode=[string]$s.AMRunningMode; antivirus=$s.AntivirusEnabled; realtime=$s.RealTimeProtectionEnabled;
signature_age_days=$s.AntivirusSignatureAge; tamper=$s.IsTamperProtected} | ConvertTo-Json -Compress
""")

def execution():
    r = query("""
$d = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard
@{user_mode_ci=$d.UsermodeCodeIntegrityPolicyEnforcementStatus} | ConvertTo-Json -Compress
""")
    r["mode"] = {0:"off",1:"audit",2:"enforced"}.get(r.get("data",{}).get("user_mode_ci"),"unknown")
    r["note"] = "Status only. Does not prove any particular file will be blocked. No policy changes."
    return r

def firewall():
    return query("""
$p = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
@{profiles=@($p | ForEach-Object { @{name=[string]$_.Name; enabled=[string]$_.Enabled} })} | ConvertTo-Json -Depth 4 -Compress
""")

def personal():
    r = query("""
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = [Security.Principal.WindowsPrincipal]::new($id)
@{elevated_admin=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} | ConvertTo-Json -Compress
""")
    r["checklist"] = ["Use a separate standard Windows account for games, without personal logins.",
        "Prefer a separate trusted device for sensitive accounts; separate Windows accounts are not VM isolation.",
        "Use passkeys/MFA, review sessions and keep separate backups.",
        "Do not disable protection or approve unexpected elevation."]
    r["note"] = "No credentials read. Current token is not proof of isolation."
    return r

def emergency():
    return {"status":"guidance_only","steps":[
        "Disconnect network manually if compromise is suspected; stop personal logins on affected device.",
        "From a trusted device, revoke sessions, change affected passwords and review MFA and recovery settings.",
        "Review Defender Protection History and request a full or offline scan in Windows Security.",
        "Seek trusted technical support; consider clean reinstall if compromised; restore verified backups."],
        "note":"No automatic network or file changes."}
