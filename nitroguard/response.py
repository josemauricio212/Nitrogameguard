"""Explicit user-invoked remediation and account security diagnostics."""
import argparse
import json
from nitroguard.windows.remediation import executable_review, active_count, remove_active, CONFIRM_ALL
from nitroguard.windows.identity import posture
from nitroguard.shields.monitor import analyze
from nitroguard.windows.powershell import read_events

def identity_review(events_fn=read_events,posture_fn=posture):
    r=events_fn(seconds=60,limit=300)
    available=r.get("status")=="ok" and isinstance(r.get("events"),list)
    signals=[]
    if available:
        signals=[a["signal"] for a in analyze(r["events"],set()) if a["signal"] in
                 {"lsass_memory_read_access_review","browser_process_access_review",
                  "developer_process_access_review","messenger_process_access_review"}]
    return {"native_protections":posture_fn(),
            "event_coverage":"incomplete" if not available or r.get("possibly_truncated") is not False else "sampled_configuration_unverified",
            "account_signals":signals,"account_theft_prevented":False,
            "guidance":["Use a standard Windows account and official game installers.",
                        "Enable MFA or passkeys; use unique passwords.",
                        "If compromise is suspected, disconnect and revoke sessions from a trusted device; change passwords there.",
                        "Review Windows Security and official account security pages."],
            "note":"Process access is not proof of credential theft. No credentials or raw paths returned."}

def main():
    p=argparse.ArgumentParser(description="Nitro native response and identity review")
    sub=p.add_subparsers(dest="command",required=True)
    scan=sub.add_parser("review-executable")
    scan.add_argument("path")
    scan.add_argument("--confirm-scan",action="store_true",help="Defender may quarantine/remove detected threats under its policy")
    sub.add_parser("active-threats")
    rm=sub.add_parser("remove-active",help="Native Defender removal of ALL active detected threats, not a single file")
    rm.add_argument("--expected-count",type=int,required=True)
    rm.add_argument("--confirm",choices=[CONFIRM_ALL],required=True)
    sub.add_parser("identity-review")
    a=p.parse_args()
    try:
        if a.command=="review-executable":
            out=executable_review(a.path,a.confirm_scan)
        elif a.command=="active-threats":
            n=active_count()
            out={"active_count":n,"scope":"all_active_defender_detected_threats","note":"None means unavailable"}
        elif a.command=="remove-active":
            out=remove_active(a.expected_count,a.confirm)
        else:
            out=identity_review()
        print(json.dumps(out,ensure_ascii=True,indent=2))
        return 2 if out.get("status") in {"not_requested","request_failed_or_unconfirmed"} else 0
    except (ValueError,OSError) as exc:
        print(json.dumps({"status":"not_requested","reason":str(exc)},ensure_ascii=True))
        return 2

if __name__=="__main__":
    raise SystemExit(main())
