from pathlib import PureWindowsPath

def behavior_signal(event):
    if event.get("id") != 1:
        return None
    image = PureWindowsPath(event.get("data", {}).get("Image") or "")
    if any(part.lower() in {"downloads", "temp", "tmp"} for part in image.parts[:-1]):
        return "execution_from_download_or_temp_review"
    return None
