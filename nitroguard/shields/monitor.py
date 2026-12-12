import time
from nitroguard.shields.accounts import account_signal
from nitroguard.shields.behavior import behavior_signal
from nitroguard.shields.network import network_signal
from nitroguard.windows.powershell import read_events

def analyze(events, indicators):
    alerts = []
    for event in events:
        for signal in (account_signal(event), behavior_signal(event), network_signal(event, indicators)):
            if signal:
                alerts.append({"record": event.get("record"), "signal": signal,
                               "severity": "info" if signal in {"execution_from_download_or_temp_review", "lsass_memory_read_access_review"} else "attention",
                               "verdict": "review_required", "note": "Single telemetry signal; not proof of malware"})
    return alerts

def watch(indicators, game_mode=False, cycles=1):
    interval = 15  # identical observation cadence in game mode
    seen = set()
    for n in range(cycles):
        result = read_events(seconds=interval + 30, limit=300)
        if result["status"] != "ok":
            yield result
            return
        rows = result["events"]
        fresh = [e for e in rows if e.get("record") not in seen]
        seen.update(e.get("record") for e in rows)
        if len(seen) > 5000:
            seen = set(sorted(x for x in seen if isinstance(x, int))[-3000:])
        yield {"status": "observed", "alerts": analyze(fresh, indicators),
               "possibly_truncated": result["possibly_truncated"],
               "note": "No alerts does not mean safe. Sysmon configuration and sampling limit coverage."}
        if n + 1 < cycles:
            time.sleep(interval)
