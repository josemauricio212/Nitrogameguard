"""Security Health: read-only view of Windows protections, without elevation.

Reads Defender status, Controlled Folder Access, firewall profiles and the
Smart App Control state, then explains each item. It never changes a setting.
"""
import json
from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, UNAVAILABLE, Alert, worst
from nitroguard.windows.powershell import ps

STATUS_PS = r"""
$s = Get-MpComputerStatus -ErrorAction Stop
$o = [ordered]@{
  AMRunningMode = [string]$s.AMRunningMode
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  IsTamperProtected = [bool]$s.IsTamperProtected
  AntivirusSignatureAge = [int]$s.AntivirusSignatureAge
}
try { $o.ControlledFolderAccess = [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess } catch { $o.ControlledFolderAccess = $null }
try { $o.Firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { @{ Name = [string]$_.Name; Enabled = [string]$_.Enabled } }) } catch { $o.Firewall = $null }
try { $o.SmartAppControl = [int](Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name VerifiedAndReputablePolicyState -ErrorAction Stop) } catch { $o.SmartAppControl = $null }
try { $o.AppControl = [int](Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop).UsermodeCodeIntegrityPolicyEnforcementStatus } catch { $o.AppControl = $null }
$o | ConvertTo-Json -Compress -Depth 4
"""

APP_CONTROL = {0: "off", 1: "audit", 2: "enforced"}  # from ChatGPT's PR #6 (Win32_DeviceGuard)

SIGNATURE_WARN_DAYS = 3
SIGNATURE_CRITICAL_DAYS = 7


def read_status():
    """Return raw status dict, or None when the provider is unavailable."""
    result = ps(STATUS_PS, timeout=30)
    if result.get("status") != "ok":
        return None
    try:
        data = json.loads(result["output"])
    except (ValueError, KeyError):
        return None
    return data if isinstance(data, dict) else None


def defender_usable(status):
    """True only when Defender is the active, current, real-time antivirus.

    Other modules may say "no detection" only when this is True; otherwise
    their result stays inconclusive.
    """
    if not isinstance(status, dict):
        return False
    age = status.get("AntivirusSignatureAge")
    return (status.get("AMRunningMode") == "Normal"
            and status.get("AntivirusEnabled") is True
            and status.get("RealTimeProtectionEnabled") is True
            and isinstance(age, int) and 0 <= age <= SIGNATURE_CRITICAL_DAYS)


def evaluate(status):
    """Turn raw status into explained alerts. Pure function, testable anywhere."""
    if not isinstance(status, dict):
        return [Alert(UNAVAILABLE, "health_unavailable", "Estado do Defender desconhecido",
                      "Não foi possível consultar o Microsoft Defender.",
                      "Sem esse dado, nenhuma verificação do GameGuard é confiável.",
                      "Abra Segurança do Windows e confira se o Defender está ativo.")]
    out = []
    mode = status.get("AMRunningMode")
    if mode != "Normal":
        out.append(Alert(UNAVAILABLE, "defender_not_active", "Defender não é o antivírus ativo",
                         f"Modo do Defender: {mode or 'desconhecido'}.",
                         "Em modo passivo ou desligado, o Defender não protege em tempo real e o GameGuard não consegue dar resultado.",
                         "Se você tem outro antivírus, os resultados do GameGuard ficarão como inconclusivos."))
    if status.get("AntivirusEnabled") is not True or status.get("RealTimeProtectionEnabled") is not True:
        out.append(Alert(CRITICAL, "realtime_off", "Proteção em tempo real desligada",
                         "O antivírus ou a proteção em tempo real está desligado.",
                         "Malware pode rodar sem ser verificado. Malwares costumam desligar essa proteção.",
                         "Segurança do Windows > Proteção contra vírus e ameaças > ative a proteção em tempo real."))
    if status.get("IsTamperProtected") is not True:
        out.append(Alert(HIGH, "tamper_off", "Proteção contra adulteração desligada",
                         "Programas podem alterar as configurações do Defender.",
                         "É assim que muitos malwares desligam o antivírus e criam exclusões.",
                         "Segurança do Windows > Proteção contra vírus e ameaças > Gerenciar configurações > Proteção contra adulteração."))
    age = status.get("AntivirusSignatureAge")
    if not isinstance(age, int) or age > SIGNATURE_CRITICAL_DAYS:
        out.append(Alert(CRITICAL, "signatures_old", "Assinaturas do Defender muito antigas",
                         f"Idade das assinaturas: {age if isinstance(age, int) else 'desconhecida'} dias.",
                         "Malware recente não será reconhecido.",
                         "Conecte à internet e rode o Windows Update ou 'Verificar atualizações' no Defender."))
    elif age > SIGNATURE_WARN_DAYS:
        out.append(Alert(ATTENTION, "signatures_aging", "Assinaturas do Defender desatualizadas",
                         f"Idade das assinaturas: {age} dias.", "Detecção de ameaças novas fica pior.",
                         "Atualize o Defender quando possível."))
    cfa = status.get("ControlledFolderAccess")
    if cfa == 0:
        out.append(Alert(INFO, "cfa_off", "Proteção contra ransomware desligada",
                         "O Acesso controlado a pastas está desligado.",
                         "Ele impede que programas desconhecidos alterem seus documentos.",
                         "Considere ativar em modo de auditoria primeiro: Segurança do Windows > Proteção contra ransomware."))
    elif cfa == 2:
        out.append(Alert(INFO, "cfa_audit", "Proteção contra ransomware em auditoria",
                         "O Acesso controlado a pastas está só registrando, sem bloquear.", "Bom para testar compatibilidade.",
                         "Depois de alguns dias sem problemas, considere ativar o bloqueio."))
    profiles = status.get("Firewall")
    if isinstance(profiles, list):
        off = [p.get("Name") for p in profiles if isinstance(p, dict) and str(p.get("Enabled")).lower() == "false"]
        if off:
            out.append(Alert(HIGH, "firewall_off", "Firewall desligado",
                             f"Perfis desligados: {', '.join(map(str, off))}.",
                             "Sem firewall, conexões indesejadas ficam mais fáceis.",
                             "Segurança do Windows > Firewall e proteção de rede > ative todos os perfis."))
    sac = status.get("SmartAppControl")
    if sac == 2:
        out.append(Alert(INFO, "sac_eval", "Smart App Control em avaliação",
                         "O Windows ainda está decidindo se liga o Smart App Control.",
                         "Ele bloqueia apps sem assinatura ou reputação; pode afetar instaladores de jogos.", "Nenhuma ação necessária."))
    elif sac == 0:
        out.append(Alert(INFO, "sac_off", "Smart App Control desligado",
                         "A verificação de reputação de todos os apps não está ativa.",
                         "É uma camada a menos contra programas desconhecidos.",
                         "Informativo. Religar pode exigir reinstalar o Windows em algumas versões."))
    return out


def report(status=None):
    status = read_status() if status is None else status
    alerts = evaluate(status)
    app_control = APP_CONTROL.get((status or {}).get("AppControl"), "unknown")
    return {"overall": worst(a.level for a in alerts) if alerts else INFO,
            "defender_usable": defender_usable(status),
            "execution_control": app_control,
            "alerts": alerts,
            "note": "Somente leitura. O GameGuard não altera configurações do Windows."}
