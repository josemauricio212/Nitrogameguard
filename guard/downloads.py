"""Download Shield: watch a downloads folder and check each finished file.

Uses periodic snapshots instead of change notifications. A snapshot diff
cannot "lose events" the way a notification queue can: anything that changed
between two polls is seen on the next poll. Files are checked one at a time.
Nothing is executed, moved or deleted.
"""
import os
import stat
import time
from pathlib import Path
from .alerts import ATTENTION, CRITICAL, HIGH, INFO, Alert
from .engine import EXECUTABLE, checked_file, fingerprint, scan
from .windows import ps

PARTIAL = {".crdownload", ".part", ".partial", ".tmp", ".download", ".aria2", ".!qb", ".opdownload"}
SCAN_EXT = EXECUTABLE | {".zip", ".rar", ".7z", ".iso", ".img", ".cab"}
MAX_HASH_BYTES = 2 * 1024 ** 3


def list_files(folder):
    """Top-level regular files only: {name: (size, mtime_ns)}. Links are skipped."""
    out = {}
    with os.scandir(folder) as it:
        for entry in it:
            try:
                if entry.is_symlink():
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 1024:
                out[entry.name] = (st.st_size, st.st_mtime_ns)
    return out


def is_partial(name, names):
    low = name.lower()
    if any(low.endswith(ext) for ext in PARTIAL):
        return True
    # aria2-style downloaders keep a control file next to the data while downloading
    return any((name + ext) in names for ext in (".aria2", ".part", ".crdownload"))


def from_internet(path):
    """Read the Mark of the Web zone. True/False, or None if unknown."""
    if os.name != "nt":
        return None
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as f:
            text = f.read(4096)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    for line in text.splitlines():
        if line.strip().lower().startswith("zoneid="):
            return line.split("=", 1)[1].strip() in {"3", "4"}
    return None


def signature_status(path, ps_fn=ps):
    """Authenticode status string (Valid, NotSigned, HashMismatch...) or None."""
    result = ps_fn("(Get-AuthenticodeSignature -LiteralPath $env:NITRO_SIG_PATH).Status.ToString()",
                   {"NITRO_SIG_PATH": str(path)}, timeout=60)
    if result.get("status") != "ok":
        return None
    return result.get("output", "").strip() or None


def analyze_download(path, use_defender=True, ps_fn=ps, scan_fn=scan):
    path = Path(path)
    name = path.name
    report = {"file": name, "verdict": "inconclusive", "alerts": []}
    try:
        p = checked_file(path)
        size = p.stat().st_size
    except (OSError, ValueError) as exc:
        report["reason"] = f"unsupported_or_changed: {exc}"
        return report
    report["bytes"] = size
    suffix = p.suffix.lower()
    risky = suffix in SCAN_EXT
    report["from_internet"] = from_internet(p)
    if suffix in {".exe", ".msi", ".dll", ".scr", ".ps1"}:
        report["signature"] = signature_status(p, ps_fn)
    if size > MAX_HASH_BYTES:
        # Large game data (.bin and similar): Defender real-time protection already
        # scanned it on write; re-hashing many GB would cost minutes of SSD time.
        report["flags"] = ["not_hashed_size_limit"]
        report["note"] = "Arquivo grande: não verificado novamente pelo GameGuard."
    else:
        try:
            r = scan_fn(p) if (use_defender and risky) else fingerprint(p)
        except (OSError, ValueError) as exc:
            report["reason"] = f"changed_or_failed: {exc}"
            report["alerts"] = download_alerts(report, risky)
            return report
        report["sha256"], report["flags"] = r.get("sha256"), r.get("flags", [])
        if use_defender and risky:
            report["defender"], report["verdict"], report["note"] = r.get("defender"), r.get("verdict"), r.get("note")
    if not risky and report["verdict"] == "inconclusive":
        report["verdict"] = "low_risk_type_not_scanned"
    report["alerts"] = download_alerts(report, risky)
    return report


def download_alerts(r, risky):
    name, out = r["file"], []
    if r.get("verdict") == "threat_detected":
        out.append(Alert(CRITICAL, "download_threat", "Ameaça detectada em download",
                         f"O Defender detectou ameaça em {name}.",
                         "Abrir esse arquivo pode instalar malware e roubar suas contas.",
                         "Não abra o arquivo. Veja Segurança do Windows > Histórico de proteção.", name))
    if "double_extension" in r.get("flags", []):
        out.append(Alert(HIGH, "double_extension", "Extensão disfarçada",
                         f"{name} parece um documento ou imagem, mas é um programa.",
                         "É um truque comum para enganar quem abre o arquivo.", "Não abra. Apague se não esperava esse arquivo.", name))
    sig = r.get("signature")
    if sig == "HashMismatch":
        out.append(Alert(HIGH, "signature_broken", "Assinatura digital inválida",
                         f"{name} foi alterado depois de assinado.", "Pode ter sido modificado para incluir malware.",
                         "Não execute. Baixe de outra fonte ou descarte.", name))
    elif sig == "NotSigned":
        out.append(Alert(ATTENTION, "unsigned", "Programa sem assinatura",
                         f"{name} não tem assinatura digital.", "Não dá para saber quem criou o programa.",
                         "Antes de instalar, use 'guard snapshot before' para o GameGuard comparar o sistema depois.", name))
    if risky and r.get("verdict") == "inconclusive" and not any(a.level == CRITICAL for a in out):
        out.append(Alert(ATTENTION, "download_inconclusive", "Verificação inconclusiva",
                         f"Não foi possível concluir a verificação de {name}.",
                         r.get("note") or r.get("reason") or "O Defender pode estar indisponível.",
                         "Confira o Security Health ('guard health') antes de abrir.", name))
    if r.get("verdict") == "no_detection" and not out:
        out.append(Alert(INFO, "download_checked", "Download verificado",
                         f"Nenhuma detecção em {name}.", "Nenhuma detecção não garante que é seguro.",
                         "Se for instalar, rode 'guard snapshot before' antes.", name))
    return out


class DownloadWatcher:
    def __init__(self, folder, analyzer=analyze_download, stable_polls=2, scan_existing=False):
        self.folder = Path(folder)
        self.analyzer = analyzer
        self.stable_polls = max(2, int(stable_polls))
        self.state = {}
        self.done = {} if scan_existing else dict(list_files(self.folder))

    def poll(self):
        current = list_files(self.folder)
        names = set(current)
        ready = []
        for name, sig in current.items():
            if is_partial(name, names):
                self.state.pop(name, None)
                continue
            prev = self.state.get(name)
            count = prev[1] + 1 if prev and prev[0] == sig else 1
            self.state[name] = (sig, count)
            if count >= self.stable_polls and self.done.get(name) != sig:
                ready.append((name, sig))
        for gone in set(self.state) - names:
            self.state.pop(gone, None)
        results = []
        for name, sig in ready:  # strictly one file at a time
            results.append(self.analyzer(self.folder / name))
            self.done[name] = sig
        return results


def watch(folder, interval=5, cycles=None, **kw):
    w = DownloadWatcher(folder, **kw)
    n = 0
    while cycles is None or n < cycles:
        for result in w.poll():
            yield result
        n += 1
        if cycles is None or n < cycles:
            time.sleep(interval)
