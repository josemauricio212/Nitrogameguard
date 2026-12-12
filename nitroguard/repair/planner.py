"""Conservative repair decisions: delegate executable remediation to trusted providers."""
from pathlib import PureWindowsPath

EXEC = {".exe",".dll",".msi",".sys",".scr",".com",".bat",".cmd",".ps1",".js",".vbs",".lnk",".jar",".cpl"}
DOCUMENT = {".pdf",".docx",".xlsx",".pptx",".txt",".jpg",".jpeg",".png"}
ARCHIVES = {".zip",".rar",".7z"}
VERDICTS = {"threat_detected","inconclusive","no_detection_unconfirmed"}

def plan(filename, verdict, launcher="unknown"):
    if verdict not in VERDICTS:
        raise ValueError("Unsupported verdict")
    if launcher not in {"steam","epic","unknown"}:
        raise ValueError("Unsupported launcher")
    ext = PureWindowsPath(filename).suffix.lower()
    steps = []
    if verdict == "threat_detected":
        steps.append("Do not open the affected file. Review Defender Protection History and follow its remediation.")
    else:
        steps.append("No conclusive clearance. Do not execute unknown files.")
    if launcher == "steam":
        steps.append("In Steam, use Properties > Installed Files > Verify integrity of game files.")
    elif launcher == "epic":
        steps.append("In Epic Games Launcher, open Library > Manage > Verify.")
    else:
        steps.append("Obtain a replacement only from the official publisher or authorized launcher.")
    if ext in EXEC:
        strategy = "official_replacement_or_defender_remediation"
    elif ext in ARCHIVES:
        strategy = "archive_review_or_official_redownload"
    elif ext in DOCUMENT:
        strategy = "format_specific_reconstruction_future"
    else:
        strategy = "official_replacement_or_manual_review"
    steps.append("Rescan the official replacement and verify its integrity; absence of detection is not proof of safety.")
    return {"status":"guidance_only","strategy":strategy,"observed_verdict":verdict,
            "launcher":launcher,"steps":steps,"modified":False,"execution_authorized":False,
            "note":"No in-place modification, quarantine action or executable rewriting."}
