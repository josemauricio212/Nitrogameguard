"""Read-only native security posture; never reads credentials or browser storage."""
import json
from nitroguard.windows.powershell import ps

POSTURE_PS = r"""
$d = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
@{Services=@($d.SecurityServicesRunning); AppControl=$d.UsermodeCodeIntegrityPolicyEnforcementStatus} | ConvertTo-Json -Compress
"""
def posture(ps_fn=ps):
    out={"credential_guard":"unknown","memory_integrity":"unknown","app_control":"unknown",
         "browser_session_protection":"not_verified","settings_changed":False}
    result=ps_fn(POSTURE_PS,timeout=30)
    if result.get("status")!="ok":
        return out
    try:
        d=json.loads(result["output"])
        services=d.get("Services")
        if isinstance(services,list) and all(type(x) is int for x in services):
            out["credential_guard"]="running" if 1 in services else "not_reported_running"
            out["memory_integrity"]="running" if 2 in services else "not_reported_running"
        mode=d.get("AppControl")
        if type(mode) is int:
            out["app_control"]={0:"off",1:"audit",2:"enforced"}.get(mode,"unknown")
    except (ValueError,KeyError,AttributeError,TypeError):
        pass
    return out
