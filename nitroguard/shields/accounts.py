"""Review process-access telemetry, not credentials or session contents."""
from pathlib import PureWindowsPath

BROWSERS={"chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe","vivaldi.exe"}
GAME_CLIENTS={"steam.exe","steamwebhelper.exe","epicgameslauncher.exe","epicwebhelper.exe"}
DEVELOPER_CLIENTS={"code.exe","code - insiders.exe"}
MESSENGERS={"discord.exe","discordptb.exe","discordcanary.exe"}

def account_signal(event):
    if event.get("id") != 10:
        return None
    data=event.get("data",{})
    if not isinstance(data,dict):
        return None
    target_path=data.get("TargetImage")
    if not isinstance(target_path,str):
        return None
    target=PureWindowsPath(target_path).name.lower()
    try:
        access=int(data.get("GrantedAccess") or "",16)
    except (ValueError,TypeError):
        return None
    if not 0<=access<=0xffffffff:
        return None
    if target=="lsass.exe" and access & 0x0010:
        return "lsass_memory_read_access_review"
    if target not in BROWSERS | GAME_CLIENTS | DEVELOPER_CLIENTS | MESSENGERS:
        return None
    source=data.get("SourceImage")
    if not isinstance(source,str) or not source or not target_path:
        return None
    src=PureWindowsPath(source)
    dst=PureWindowsPath(target_path)
    if src==dst:
        return None  # same image can be legitimate multiprocess activity; not proof of safety
    # Cross-image access to a browser/client process is a review signal, not a theft verdict.
    if access & (0x0010 | 0x0020 | 0x0008 | 0x0002):
        if target in DEVELOPER_CLIENTS:
            return "developer_process_access_review"
        if target in MESSENGERS:
            return "messenger_process_access_review"
        return "browser_process_access_review"
    return None
