"""Manual pre-execution review; never launches or authorizes a program."""
from pathlib import Path
from nitroguard.shields.downloads import analyze_download
from nitroguard.windows.health import read_status, defender_usable, APP_CONTROL

def preflight(path, analyze_fn=analyze_download, status_fn=read_status):
    status=status_fn()
    report=analyze_fn(Path(path))
    mode=APP_CONTROL.get((status or {}).get("AppControl"),"unknown")
    reasons=[]
    if not defender_usable(status):
        reasons.append("defender_unavailable_or_stale")
    if mode!="enforced":
        reasons.append("native_execution_policy_not_confirmed")
    if report.get("verdict")=="threat_detected":
        reasons.append("threat_detected")
    if report.get("signature")!="Valid":
        reasons.append("signature_not_validated")
    if report.get("verdict") != "no_detection":
        reasons.append("scan_not_conclusive")
    return {"file":Path(path).name,"review":"do_not_execute" if reasons else "manual_review_required",
            "reasons":reasons,"app_control":mode,"scan_verdict":report.get("verdict","inconclusive"),
            "signature":report.get("signature"),"flags":report.get("flags",[]),
            "enforcement_by_guard":False,"execution_authorized":False,
            "note":"Review only. Never launches files. Unknown installers should not be executed."}
