import argparse
import json
from .archive_inspector import inspect_zip
from .trusted_replacement import verify_candidate
from .planner import plan, VERDICTS

def main():
    p = argparse.ArgumentParser(description="Nitro FileRepair alpha: read-only triage")
    sub = p.add_subparsers(dest="command",required=True)
    z = sub.add_parser("inspect-zip")
    z.add_argument("path")
    v = sub.add_parser("verify-original")
    v.add_argument("path")
    v.add_argument("--sha256",required=True)
    r = sub.add_parser("plan")
    r.add_argument("filename")
    r.add_argument("--verdict",choices=sorted(VERDICTS),required=True)
    r.add_argument("--launcher",choices=["steam","epic","unknown"],default="unknown")
    a = p.parse_args()
    try:
        if a.command == "inspect-zip":
            report = inspect_zip(a.path)
        elif a.command == "verify-original":
            report = verify_candidate(a.path,a.sha256)
        else:
            report = plan(a.filename,a.verdict,a.launcher)
        print(json.dumps(report,ensure_ascii=True,indent=2))
        return 2 if report["status"] in {"inconclusive","reference_hash_mismatch"} else 0
    except (ValueError,OSError):
        print(json.dumps({"status":"inconclusive","modified":False,"execution_authorized":False}))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
