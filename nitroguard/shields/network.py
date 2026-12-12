import ipaddress
from pathlib import Path

def load_indicators(path=None):
    if path is None:
        return set()
    p = Path(path)
    if p.stat().st_size > 256 * 1024:
        raise ValueError("IOC file too large")
    return {ipaddress.ip_address(s) for line in p.read_text(encoding="utf-8").splitlines()
            if (s := line.split("#", 1)[0].strip())}

def network_signal(event, indicators):
    if event.get("id") != 3:
        return None
    try:
        ip = ipaddress.ip_address(event.get("data", {}).get("DestinationIp") or "")
    except ValueError:
        return None
    return "destination_ip_matches_local_indicator" if ip in indicators else None
