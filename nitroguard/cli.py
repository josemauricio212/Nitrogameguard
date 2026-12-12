import argparse
import os
import json
import sys
from dataclasses import asdict
from nitroguard.core.alerts import Alert, AlertStore, LABEL
from nitroguard.engine.scan import fingerprint, scan
from nitroguard.shields.lab import simulate
from nitroguard.shields.monitor import watch
from nitroguard.shields.network import load_indicators
from nitroguard.recovery.quarantine import hold


def _jsonable(obj):
    if isinstance(obj, Alert):
        return asdict(obj)
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    return obj


def _emit(alerts, store, as_json, extra=None, notifier=None):
    """Record every alert before showing it, then notify and print."""
    for a in alerts:
        alert_id, is_new = store.record(a)
        if notifier is not None:
            notifier.notify(alert_id, a, is_new)
    if as_json:
        print(json.dumps(_jsonable({**(extra or {}), "alerts": alerts}), ensure_ascii=False, indent=2), flush=True)
        return
    if extra:
        for k, v in extra.items():
            print(f"{k}: {v}")
    if not alerts:
        print("[OK] Nenhum alerta. Isso não garante que está tudo seguro.")
    for a in alerts:
        print(a.line())
        print(f"    O que houve: {a.what}")
        print(f"    Por que importa: {a.why}")


def main():
    try:
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser(description="Experimental NitroGameGuard; not an antivirus replacement")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument("--no-notify", action="store_true", help="não mostrar notificações na área de trabalho")
    parser.add_argument("--db", help="caminho do banco de alertas (padrão: %%LOCALAPPDATA%%\\NitroGameGuard)")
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
    sub.add_parser("health", help="Security Health: estado das proteções do Windows (somente leitura)")
    p = sub.add_parser("watch-downloads", help="Download Shield: vigia uma pasta e verifica cada download concluído")
    p.add_argument("folder")
    p.add_argument("--interval", type=int, default=5, choices=range(2, 301), metavar="2..300")
    p.add_argument("--cycles", type=int, help="número de verificações (padrão: contínuo)")
    p.add_argument("--no-defender", action="store_true", help="não pedir verificação ao Defender")
    p.add_argument("--scan-existing", action="store_true", help="verificar também arquivos que já estavam na pasta")
    p.add_argument("--queue-db", help="fila SQLite experimental em pasta confiável fora dos downloads")
    p = sub.add_parser("snapshot", help="Install Diff: foto do sistema antes/depois de instalar")
    p.add_argument("name", choices=["before", "after"])
    sub.add_parser("diff", help="Install Diff: compara as fotos before e after")
    sub.add_parser("gui", help="abre a interface gráfica")
    p = sub.add_parser("alerts", help="lista alertas pendentes")
    p.add_argument("--mark", nargs=2, metavar=("ID", "STATUS"), help="STATUS: seen, resolved ou false_positive")
    for name in ("execution", "personal", "emergency"):
        sub.add_parser(name)
    p = sub.add_parser("integrity-baseline", help="Hash explicitly selected files")
    p.add_argument("paths", nargs="+")
    p = sub.add_parser("integrity-check", help="Compare with trusted baseline")
    p.add_argument("manifest")
    args = parser.parse_args()
    if args.json and hasattr(sys.stdout, "reconfigure"):
        # JSON is UTF-8 by definition; a Windows pipe would otherwise get cp1252 (seen in VM-TEST-01)
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if args.command in {"execution","personal","emergency","integrity-baseline","integrity-check"}:
            from nitroguard.shields.prevention import execution, personal, emergency
            from nitroguard.shields.integrity import baseline, compare, load_manifest
            if args.command == "integrity-baseline":
                r = baseline(args.paths)
            elif args.command == "integrity-check":
                r = compare(load_manifest(args.manifest))
            else:
                r = {"execution":execution,"personal":personal,"emergency":emergency}[args.command]()
            print(json.dumps(r, ensure_ascii=True))
            if args.command == "integrity-check":
                return 1 if any(x["status"] != "unchanged" for x in r["files"]) else 0
            if args.command == "execution" and (r["mode"] == "unknown" or r["coverage"] == "unavailable"):
                return 2
            return 2 if r.get("status") == "unavailable" else 0
        def make_notifier(store):
            if args.no_notify or os.name != "nt":
                return None
            from nitroguard.notify.notifier import Notifier
            return Notifier(store)

        if args.command == "gui":
            from nitroguard.ui.gui import main as gui_main
            return gui_main(db=args.db, notify=not args.no_notify)
        if args.command == "health":
            from nitroguard.windows.health import report
            r = report()
            with _closing(AlertStore(args.db)) as store:
                _emit(r["alerts"], store, args.json, {"geral": LABEL[r["overall"]], "defender_utilizavel": r["defender_usable"],
                                                     "controle_de_execucao": r["execution_control"]}, make_notifier(store))
            return 2 if not r["defender_usable"] else 0
        if args.command == "watch-downloads":
            from nitroguard.shields.downloads import analyze_download, watch as watch_downloads
            analyzer = (lambda p: analyze_download(p, use_defender=False)) if args.no_defender else analyze_download
            with _closing(AlertStore(args.db)) as store:
                notifier = make_notifier(store)
                options=dict(interval=args.interval, cycles=args.cycles, analyzer=analyzer,
                             scan_existing=args.scan_existing, on_cycle=notifier.tick if notifier else None)
                if args.queue_db:
                    from nitroguard.shields.download_queue import watch_queued
                    if os.path.abspath(args.queue_db)==os.path.abspath(str(store.path)):
                        raise ValueError("Use um banco separado para a fila")
                    reports=watch_queued(args.folder,args.queue_db,**options)
                else:
                    reports=watch_downloads(args.folder,**options)
                for r in reports:
                    extra={"arquivo": r["file"], "veredito": r["verdict"]}
                    for k in ("stage","job_id","analysis_failed","observation_changed","native_detection_repeated","pending"):
                        if k in r:
                            extra[k]=r[k]
                    _emit(r["alerts"],store,args.json,extra,notifier)
            return 0
        if args.command == "snapshot":
            from nitroguard.shields.install import save, take_snapshot
            path = save(take_snapshot(), args.name)
            print(f"Foto '{args.name}' salva em {path}")
            if args.name == "before":
                print("Não execute instaladores desconhecidos. Se instalar um programa confiável, depois rode: python -m nitroguard snapshot after  e  python -m nitroguard diff")
            return 0
        if args.command == "diff":
            from nitroguard.shields.install import diff, load
            with _closing(AlertStore(args.db)) as store:
                alerts = diff(load("before"), load("after"))
                _emit(alerts, store, args.json, notifier=make_notifier(store))
            return 1 if any(a.level in {"critical", "unavailable"} for a in alerts) else 0
        if args.command == "alerts":
            with _closing(AlertStore(args.db)) as store:
                if args.mark:
                    store.mark(int(args.mark[0]), args.mark[1])
                    print("ok")
                    return 0
                for i, payload, repeats in store.pending(minimum="info"):
                    extra = f" (repetiu {repeats}x)" if repeats else ""
                    print(f"#{i} [{LABEL[payload['level']]}] {payload['title']}{extra}: {payload['action']}")
            return 0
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
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 2 if report.get("defender") == "unavailable" else 0
    except FileNotFoundError as exc:
        print(json.dumps({"status": "error", "type": "FileNotFoundError", "detail": str(exc)}, ensure_ascii=False))
        return 2
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"status": "error", "type": type(exc).__name__, "detail": str(exc)}, ensure_ascii=False))
        return 2


class _closing:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self.store

    def __exit__(self, *exc):
        self.store.close()
        return False


if __name__ == "__main__":
    raise SystemExit(main())
