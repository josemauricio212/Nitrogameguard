"""Readiness tools: no credential access, no security policy changes."""
import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path
from nitroguard.windows.health import read_status, defender_usable
from nitroguard.shields.prevention import personal, emergency
from nitroguard.windows.powershell import read_events
from nitroguard.shields.monitor import analyze
from nitroguard.recovery.backup import copy_verified

SERVICES = ("steam", "epic", "google", "microsoft")
CONTROLS = ("mfa_or_passkey", "unique_password", "sessions_reviewed", "recovery_ready")
ANSWERS = ("yes", "no", "unknown")

def account_review(service, answers=None):
    if service not in SERVICES:
        raise ValueError("Unsupported service")
    answers = answers or {}
    if set(answers) - set(CONTROLS) or any(v not in ANSWERS for v in answers.values()):
        raise ValueError("Invalid self-report")
    items = {k: answers.get(k, "unknown") for k in CONTROLS}
    return {"service": service, "controls": items,
            "status": "self_report_only", "verified": False,
            "missing_or_unknown": [k for k, v in items.items() if v != "yes"],
            "note": "Nenhuma senha, cookie, token ou sessão foi lida. Revise as configurações oficiais em dispositivo confiável."}

def incident_plan(kind):
    common = emergency()["steps"]
    extra = {
        "account": ["Em dispositivo limpo, revise contas vinculadas, e-mail de recuperação e transações; contate o suporte oficial."],
        "ransomware": ["Desconecte unidades de backup; preserve evidências. Não sobrescreva originais. Restaure apenas após conter o incidente."],
        "unknown": ["Não execute novamente o arquivo suspeito. Não confie apenas na ausência de alertas."]
    }
    if kind not in extra:
        raise ValueError("Invalid incident type")
    return {"status": "guidance_only", "kind": kind, "steps": common + extra[kind],
            "automatic_actions": False}

def gaming_policy(active):
    if type(active) is not bool:
        raise ValueError("Boolean required")
    return {"gaming": active, "event_interval_seconds": 15,
            "defer_optional_bulk_scans": active,
            "defer_optional_backup": active,
            "native_protection_changes": False,
            "note": "Política proposta para tarefas opcionais; não pausa a proteção do Windows. O probe abaixo mantém a mesma cadência de eventos."}

def gaming_probe(cycles=3, read_fn=read_events, sleep_fn=time.sleep):
    """Bounded monitoring sample; no raw events or private paths exported."""
    if type(cycles) is not int or not 1 <= cycles <= 12:
        raise ValueError("Cycles must be 1..12")
    start, cpu = time.monotonic(), time.process_time()
    signals, count, truncated, unavailable = 0, 0, False, False
    seen = set()
    for n in range(cycles):
        result = read_fn(seconds=45, limit=300)
        if result.get("status") != "ok":
            unavailable = True
            break
        events = result["events"]
        fresh = [e for e in events if e.get("record") not in seen]
        seen.update(e.get("record") for e in events)
        count += len(fresh)
        signals += len(analyze(fresh, set()))
        truncated |= bool(result.get("possibly_truncated"))
        if n + 1 < cycles:
            sleep_fn(15)
    elapsed = time.monotonic() - start
    return {"status": "unavailable" if unavailable else "sample_only",
            "event_count": count, "signal_count": signals,
            "possibly_truncated": truncated, "wall_seconds": round(elapsed, 3),
            "python_cpu_seconds": round(time.process_time() - cpu, 4),
            "note": "CPU apenas do Python; exclui PowerShell, Defender, FPS e GPU. Não mede eficácia nem garante cobertura."}

def validate_windows(status_fn=read_status, personal_fn=personal, events_fn=read_events):
    if os.name != "nt":
        return {"status": "unavailable", "reason": "Windows required", "validated": False}
    status = status_fn()
    identity = personal_fn()
    events = events_fn(seconds=45, limit=100)
    return {"status": "diagnostic_only", "validated": False,
            "windows_release": platform.release(), "python": platform.python_version(),
            "defender_usable": defender_usable(status),
            "defender_status_available": isinstance(status, dict),
            "account_type": identity.get("account_type", "unknown"),
            "sysmon_readable": events.get("status") == "ok",
            "sysmon_possibly_truncated": events.get("possibly_truncated"),
            "note": "Sem nomes de usuário, caminhos pessoais ou segredos. Não certifica proteção."}

def main():
    p = argparse.ArgumentParser(description="NitroGameGuard alpha readiness; experimental")
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("account")
    a.add_argument("service", choices=SERVICES)
    for control in CONTROLS:
        a.add_argument("--" + control.replace("_", "-"), choices=ANSWERS, default="unknown")
    i = sub.add_parser("incident")
    i.add_argument("kind", choices=("account", "ransomware", "unknown"))
    g = sub.add_parser("gaming-policy")
    g.add_argument("--active", action="store_true")
    g = sub.add_parser("gaming-probe")
    g.add_argument("--cycles", type=int, default=3)
    sub.add_parser("validate-windows")
    for name in ("backup", "restore"):
        b = sub.add_parser(name)
        b.add_argument("source")
        b.add_argument("destination")
        b.add_argument("--confirm", action="store_true")
        if name == "restore":
            b.add_argument("--sha256", required=True)
    args = p.parse_args()
    try:
        if args.command == "account":
            result = account_review(args.service, {k: getattr(args, k) for k in CONTROLS})
        elif args.command == "incident":
            result = incident_plan(args.kind)
        elif args.command == "gaming-policy":
            result = gaming_policy(args.active)
        elif args.command == "gaming-probe":
            result = gaming_probe(args.cycles)
        elif args.command == "validate-windows":
            result = validate_windows()
        else:
            result = copy_verified(args.source, args.destination,
                                   expected=getattr(args, "sha256", None), confirm=args.confirm)
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 2 if result.get("status") == "unavailable" else 0
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({"status": "error", "note": "Operação não confirmada ou falhou. Não utilize uma saída parcial."}))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
