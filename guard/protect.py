import argparse
import json
import time
from .downloads import Watcher
from .protection import health, firewall, execution, personal, emergency

def main():
    p = argparse.ArgumentParser(description="Experimental NitroGameGuard; no execution blocking")
    sub = p.add_subparsers(dest="command", required=True)
    w = sub.add_parser("downloads", help="Monitor a selected download folder")
    w.add_argument("folder")
    w.add_argument("--auto-scan", action="store_true", help="Consent to Defender scan requests; Defender may remediate")
    w.add_argument("--interval", type=int, choices=range(5,121), default=15, metavar="5..120")
    w.add_argument("--cycles", type=int, default=0, help="0 means until Ctrl+C")
    for name in ("health","execution","personal","emergency"):
        sub.add_parser(name)
    a = p.parse_args()
    def emit(d):
        print(json.dumps(d, ensure_ascii=True), flush=True)
    try:
        if a.command == "downloads":
            if a.cycles < 0:
                p.error("cycles must be nonnegative")
            watcher = Watcher(a.folder, a.auto_scan, settle=max(a.interval,15))
            i=0
            emit({"status":"started","auto_scan":a.auto_scan,"note":"No execution blocking"})
            while a.cycles == 0 or i < a.cycles:
                emit(watcher.tick())
                i+=1
                if a.cycles == 0 or i < a.cycles:
                    time.sleep(a.interval)
        else:
            emit({"health":lambda:{"defender":health(),"firewall":firewall(),"execution":execution()},
                  "execution":execution,"personal":personal,"emergency":emergency}[a.command]())
        return 0
    except KeyboardInterrupt:
        emit({"status":"stopped"})
        return 0
    except (OSError, ValueError, KeyError):
        emit({"status":"unavailable","reason":"Folder or provider inaccessible or unsupported"})
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
