import argparse
import json
from .engine import fingerprint, scan
from .lab import simulate
from .monitor import watch
from .network import load_indicators
from .quarantine import hold

def main():
    parser = argparse.ArgumentParser(description="Experimental NitroGameGuard; not an antivirus replacement")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "scan", "hold"):
        p = sub.add_parser(name)
        p.add_argument("path")
        if name == "hold":
            p.add_argument("--confirm", action="store_true")
    p = sub.add_parser("monitor")
    p.add_argument("--game-mode", action="store_true")
    p.add_argument("--cycles", type=int, default=1, choices=range(1, 121), metavar="1..120")
    p.add_argument("--ioc-file")
    sub.add_parser("lab")
    args = parser.parse_args()
    try:
        if args.command == "monitor":
            for report in watch(load_indicators(args.ioc_file), args.game_mode, args.cycles):
                print(json.dumps(report, ensure_ascii=True), flush=True)
                if report["status"] == "unavailable":
                    return 2
            return 0
        if args.command == "inspect":
            report = fingerprint(args.path)
        elif args.command == "scan":
            report = scan(args.path)
        elif args.command == "hold":
            report = hold(args.path, args.confirm)
        else:
            report = simulate()
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 2 if report.get("defender") == "unavailable" else 0
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"status": "error", "type": type(exc).__name__}))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
