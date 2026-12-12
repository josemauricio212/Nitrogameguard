import ipaddress
from nitroguard.shields.monitor import analyze

def simulate():
    # Synthetic dictionaries, no real processes, sockets, credential files or malware.
    events = [
        {"id": 1, "record": 1, "data": {"Image": r"C:\Users\Demo\Downloads\demo.exe"}},
        {"id": 10, "record": 2, "data": {"TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x10"}},
        {"id": 3, "record": 3, "data": {"DestinationIp": "192.0.2.10"}},
        {"id": 1, "record": 4, "data": {"Image": r"C:\Games\demo.exe"}},
    ]
    return {"synthetic": True, "alerts": analyze(events, {ipaddress.ip_address("192.0.2.10")})}
