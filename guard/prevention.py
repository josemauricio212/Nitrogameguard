"""Read-only native protection diagnostics. Never changes policies."""
import json
from .windows import ps
from .health import read_status, APP_CONTROL

CI_EVENTS = r"""
$log = 'Microsoft-Windows-CodeIntegrity/Operational'
$info = Get-WinEvent -ListLog $log -ErrorAction Stop
if (-not $info.IsEnabled) { throw 'Log disabled' }
try {
  $events = @(Get-WinEvent -FilterHashtable @{LogName=$log; ID=3076,3077; StartTime=(Get-Date).AddMinutes(-60)} -MaxEvents 200 -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() } else { throw }
}
@{audit=@($events | Where-Object Id -eq 3076).Count; blocked=@($events | Where-Object Id -eq 3077).Count; truncated=($events.Count -ge 200)} | ConvertTo-Json -Compress
"""
TOKEN = r"""
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = [Security.Principal.WindowsPrincipal]::new($id)
@{elevated_admin=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} | ConvertTo-Json -Compress
"""

def query(script, ps_fn):
    r = ps_fn(script)
    if r.get("status") != "ok":
        return None
    try:
        d = json.loads(r["output"])
        return d if isinstance(d, dict) else None
    except (ValueError, TypeError, KeyError):
        return None

def execution(status_fn=read_status, ps_fn=ps):
    mode = APP_CONTROL.get((status_fn() or {}).get("AppControl"), "unknown")
    events = query(CI_EVENTS, ps_fn)
    valid = (isinstance(events, dict) and
             all(type(events.get(k)) is int and 0 <= events[k] <= 200 for k in ("audit", "blocked")) and
             type(events.get("truncated")) is bool and events["audit"] + events["blocked"] <= 200)
    return {"mode":mode, "events_last_hour":events if valid else None,
            "coverage":"limited" if valid else "unavailable", "enforcement_by_guard":False,
            "note":"Contagens do Code Integrity, sem vínculo com arquivo específico. Zero eventos não prova proteção."}

def personal(ps_fn=ps):
    d = query(TOKEN, ps_fn) or {}
    elevated = d.get("elevated_admin")
    if type(elevated) is not bool:
        elevated = None
    return {"elevated_admin":elevated, "isolation_verified":False,
            "status":"review_required" if elevated is not None else "unavailable",
            "checklist":["Use conta padrão separada para jogos, sem sessões pessoais.",
                         "Prefira dispositivo confiável separado para dados sensíveis.",
                         "Use passkeys/MFA e backups separados.",
                         "Não desative proteções nem aceite elevação inesperada."],
            "note":"Token atual não comprova isolamento. Nenhuma credencial lida."}

def emergency():
    return {"status":"guidance_only","steps":[
        "Desconecte a rede manualmente se suspeitar de comprometimento.",
        "Em dispositivo confiável, revogue sessões, altere senhas afetadas e revise MFA.",
        "Consulte o Histórico de proteção e a análise offline do Defender.",
        "Procure suporte; se necessário, reinstale e restaure backups verificados."],
        "note":"Nenhuma ação automática sobre rede ou arquivos."}
