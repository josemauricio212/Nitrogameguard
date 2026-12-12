from pathlib import PureWindowsPath

def account_signal(event):
    if event.get("id") != 10:
        return None
    data = event.get("data", {})
    target = PureWindowsPath(data.get("TargetImage") or "").name.lower()
    if target != "lsass.exe":
        return None
    try:
        access = int(data.get("GrantedAccess") or "", 16)
    except ValueError:
        return None
    if access & 0x0010:
        return "lsass_memory_read_access_review"
    return None
