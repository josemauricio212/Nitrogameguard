"""Bounded interactive agent; records before notifications; no auto-start."""
import argparse
import json
import os
import time
from nitroguard.core.alerts import Alert, INFO, ATTENTION, UNAVAILABLE
from nitroguard.store import HistoryStore
from nitroguard.notify.notifier import Notifier
from nitroguard.windows.powershell import read_events
from nitroguard.windows.persistence import inventory
from nitroguard.windows.health import report
from nitroguard.shields.monitor import analyze
from nitroguard.shields.network import load_indicators
from nitroguard.shields import persistence, ransomware

INTERVAL = 15
SIGNALS = {
    "execution_from_download_or_temp_review": ("Execução em pasta de downloads ou temporária", INFO),
    "lsass_memory_read_access_review": ("Possível acesso à memória de autenticação", INFO),
    "browser_process_access_review": ("Possível acesso a processo de navegador ou cliente de jogos", ATTENTION),
    "developer_process_access_review": ("Possível acesso a processo de desenvolvimento", ATTENTION),
    "messenger_process_access_review": ("Possível acesso a processo de mensagens", ATTENTION),
    "destination_ip_matches_local_indicator": ("Conexão com indicador local", ATTENTION),
}

def event_alerts(result, seen, indicators):
    if result.get("status") != "ok":
        return [Alert(UNAVAILABLE, "sysmon_unavailable", "Monitor de eventos indisponível",
                      "Não foi possível ler o Sysmon.", "Cobertura incompleta.",
                      "Confira a disponibilidade do Sysmon; mantenha o Defender ativo.")]
    rows = result["events"]
    fresh = []
    for e in rows:
        rec = e.get("record")
        if type(rec) is int and rec not in seen:
            seen.add(rec)
            fresh.append(e)
    if len(seen) > 10000:
        keep = sorted(seen)[-5000:]
        seen.clear()
        seen.update(keep)
    alerts = []
    for signal in analyze(fresh, indicators):
        code = signal["signal"]
        if code not in SIGNALS:
            continue
        title, level = SIGNALS[code]
        alerts.append(Alert(level, code, title, "Um sinal de telemetria foi observado.",
                            "Sinal isolado não comprova malware.",
                            "Revise atividades inesperadas no Windows e consulte o Defender."))
    if result.get("possibly_truncated"):
        alerts.append(Alert(UNAVAILABLE, "sysmon_truncated", "Cobertura de eventos limitada",
                            "O limite de eventos da consulta foi atingido.", "Eventos podem ter sido perdidos.",
                            "Não interprete ausência de alertas como segurança."))
    return alerts

def run(store, notifier, folder=None, indicators=None, cycles=4, sleeper=time.sleep,
        events_fn=read_events, inventory_fn=inventory, health_fn=report, snapshot_fn=ransomware.snapshot):
    if type(cycles) is not int or not 1 <= cycles <= 120:
        raise ValueError("cycles must be 1..120")
    seen = set()
    old_inventory = None
    old_docs = None
    last_poll = None
    for i in range(cycles):
        now = time.monotonic()
        elapsed = 0 if last_poll is None else now - last_poll
        last_poll = now
        alerts = event_alerts(events_fn(seconds=min(600, max(45, int(elapsed)+15)), limit=300), seen, indicators or set())
        if elapsed > 585:
            alerts.append(Alert(UNAVAILABLE, "event_poll_gap", "Intervalo de monitoramento excedido",
                                "Uma janela de eventos pode ter sido perdida.", "Cobertura incompleta.",
                                "Confira o estado do agente e do Defender."))
        if i % 4 == 0:
            alerts.extend(health_fn()["alerts"])
        if i % 8 == 0:
            new = inventory_fn()
            alerts.extend(persistence.compare(old_inventory if old_inventory is not None else new, new))
            old_inventory = new
        if folder is not None:
            new_docs = snapshot_fn(folder)
            if i > 0 or new_docs is None:
                alerts.extend(ransomware.compare(old_docs if i > 0 else new_docs, new_docs))
            old_docs = new_docs
        for alert in alerts:
            aid, is_new = store.record(alert)
            notifier.notify(aid, alert, is_new)
        notifier.tick()
        yield {"cycle": i+1, "alerts": len(alerts), "status":"observation_only",
               "note":"A ausência de alertas não comprova segurança."}
        if i+1 < cycles:
            sleeper(INTERVAL)

def main():
    p = argparse.ArgumentParser(description="NitroGuard experimental foreground agent")
    p.add_argument("--folder", help="Explicit trusted document folder, nonrecursive")
    p.add_argument("--cycles", type=int, default=4, choices=range(1,121))
    p.add_argument("--ioc-file")
    p.add_argument("--db")
    p.add_argument("--game-mode", action="store_true", help="Defer noncritical notifications only")
    args = p.parse_args()
    if os.name != "nt":
        print("Windows required")
        return 2
    store = HistoryStore(args.db)
    try:
        notifier = Notifier(store)
        if args.game_mode:
            from nitroguard.notify.notifier import QUNS_D3D_FULLSCREEN
            notifier.state_fn = lambda: QUNS_D3D_FULLSCREEN
        for result in run(store, notifier, args.folder, load_indicators(args.ioc_file), args.cycles):
            print(json.dumps(result, ensure_ascii=True), flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    finally:
        store.close()

if __name__ == "__main__":
    raise SystemExit(main())
