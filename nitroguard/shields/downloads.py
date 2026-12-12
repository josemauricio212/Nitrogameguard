"""Download Shield: watch a downloads folder and check each finished file.

Uses periodic snapshots instead of change notifications. Snapshots miss transient changes and cannot prove download completion. Subfolders are included up to an
entry limit; when the limit is hit or something cannot be read, coverage is
reported as incomplete instead of pretending everything was seen.
At most one file is analyzed per poll. Nothing is executed, moved or deleted.

Merged from Claude (PR #5) and ChatGPT (PR #6): recursion, coverage flag,
one-operation-per-cycle and post-inspection recheck come from PR #6.
"""
import os
import stat
import time
from pathlib import Path
from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, Alert
from nitroguard.shields import antibodies
from nitroguard.engine.scan import EXECUTABLE, blocked_report, checked_file, fingerprint, scan
from nitroguard.windows.powershell import ps

PARTIAL = {".crdownload", ".part", ".partial", ".tmp", ".download", ".aria2", ".!qb", ".opdownload"}
SCAN_EXT = EXECUTABLE | {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".msix", ".appx", ".hta",
                         ".wsf", ".jar", ".cpl", ".com"}
MAX_HASH_BYTES = 2 * 1024 ** 3
MAX_ENTRIES = 10000


def _is_link(st, entry=None):
    if entry is not None and entry.is_symlink():
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 1024)


def scan_tree(folder, limit=MAX_ENTRIES):
    """Regular files under folder: ({relative_path: (size, mtime_ns)}, incomplete).

    Only size and mtime are used: on Windows, os.scandir leaves st_ino, st_dev
    and st_nlink at zero (documented Python behavior), so they must not be
    part of the signature. Hardlink/identity checks happen later in
    engine.checked_file, which uses a real os.stat().
    """
    root = watch_root(folder)
    out, incomplete, count = {}, False, 0
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            if directory.is_symlink() or _is_link(directory.lstat()):
                incomplete = True
                continue
            it = os.scandir(directory)
        except OSError:
            incomplete = True
            continue
        with it:
            for entry in it:
                count += 1
                if count > limit:
                    return out, True
                try:
                    st = entry.stat(follow_symlinks=False)
                    if _is_link(st, entry):
                        incomplete = True  # links/junctions are not followed
                    elif stat.S_ISDIR(st.st_mode):
                        stack.append(Path(entry.path))
                    elif stat.S_ISREG(st.st_mode):
                        out[str(Path(entry.path).relative_to(root))] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    incomplete = True
    return out, incomplete


def list_files(folder):
    """Backward-compatible helper: files only, ignoring the coverage flag."""
    return scan_tree(folder)[0]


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
        if use_defender:
            _apply_blocked(report, path, ps_fn)
        return report
    report["bytes"] = size
    suffix = p.suffix.lower()
    risky = suffix in SCAN_EXT
    report["from_internet"] = from_internet(p)
    if suffix in {".exe", ".msi", ".dll", ".scr", ".ps1"}:
        report["signature"] = signature_status(p, ps_fn)
    if size > MAX_HASH_BYTES:
        # Large files are not verified here; real-time coverage is not assumed.
        report["flags"] = ["not_hashed_size_limit"]
        report["note"] = "Arquivo grande: análise adicional não realizada; cobertura desconhecida."
    else:
        try:
            r = scan_fn(p) if (use_defender and risky) else fingerprint(p)
        except (OSError, ValueError) as exc:
            report["reason"] = f"changed_or_failed: {exc}"
            if use_defender:
                _apply_blocked(report, path, ps_fn)
            report["alerts"] = download_alerts(report, risky)
            return report
        report["sha256"], report["flags"] = r.get("sha256"), r.get("flags", [])
        if use_defender and risky:
            report["defender"], report["verdict"], report["note"] = r.get("defender"), r.get("verdict"), r.get("note")
            report["detection_ids"] = r.get("detection_ids", [])
    if not risky and report["verdict"] == "inconclusive":
        report["note"] = "Tipo fora da lista de análise Defender; não implica risco baixo."
    report["antibodies"] = antibodies.inspect(p)
    report["alerts"] = download_alerts(report, risky)
    return report


def _apply_blocked(report, path, ps_fn):
    """File unreadable or gone: ask the Defender whether it was the one that blocked it."""
    blocked = blocked_report(path, ps_fn)
    if blocked:
        report["verdict"], report["defender"], report["note"] = blocked["verdict"], blocked["defender"], blocked["note"]
        report["detection_ids"] = blocked.get("detection_ids", [])
        report["alerts"] = download_alerts(report, True)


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
                         "Antes de instalar, use 'nitroguard snapshot before' para o GameGuard comparar o sistema depois.", name))
    found = [f for f in r.get("antibodies", [])
             if not (f["id"] == "double_extension" and "double_extension" in r.get("flags", []))]
    out.extend(antibodies.to_alerts(found, name))
    if risky and r.get("verdict") == "inconclusive" and not any(a.level == CRITICAL for a in out):
        out.append(Alert(ATTENTION, "download_inconclusive", "Verificação inconclusiva",
                         f"Não foi possível concluir a verificação de {name}.",
                         r.get("note") or r.get("reason") or "O Defender pode estar indisponível.",
                         "Confira o Security Health ('nitroguard health') antes de abrir.", name))
    if r.get("verdict") in {"no_detection", "no_detection_unconfirmed"} and not out:
        out.append(Alert(INFO, "download_checked", "Sem detecção do Defender",
                         f"O Defender não registrou detecção em {name}.",
                         "Sem detecção não garante que é seguro, e a conclusão da análise não é comprovada.",
                         "Se for instalar, rode 'nitroguard snapshot before' antes.", name))
    return out


def watch_root(folder):
    """Validate the watched folder (from PR #6): a dedicated, existing, non-link folder."""
    p = Path(os.path.abspath(folder))
    if p == Path(p.anchor) or p == Path.home():
        raise ValueError("Escolha uma pasta de downloads específica, não a raiz do disco nem a pasta do usuário")
    for q in (p, *p.parents):
        if q.is_symlink() or getattr(q.lstat(), "st_file_attributes", 0) & 1024:
            raise ValueError("Pastas com links ou pontos de nova análise não são suportadas")
    if not p.is_dir():
        raise ValueError("A pasta precisa existir")
    return p


class DownloadWatcher:
    def __init__(self, folder, analyzer=analyze_download, stable_polls=2, scan_existing=False, limit=MAX_ENTRIES):
        self.folder = watch_root(folder)
        self.analyzer = analyzer
        self.stable_polls = max(2, int(stable_polls))
        self.limit = max(1, min(int(limit), MAX_ENTRIES))
        self.state = {}   # rel -> (sig, stable_count, first_stable_seq)
        self.seq = 0
        files, self.coverage_incomplete = scan_tree(self.folder, self.limit)
        self.done = {} if scan_existing else dict(files)
        self.threats = set()  # files already reported as threats (not re-analyzed while present)

    def poll(self):
        current, incomplete = scan_tree(self.folder, self.limit)
        self.coverage_incomplete = incomplete
        names = set(current)
        if not incomplete:  # entries missing from an incomplete snapshot are not assumed deleted
            self.state = {k: v for k, v in self.state.items() if k in names}
            self.done = {k: v for k, v in self.done.items() if k in names}
            self.threats &= names
        if len(self.state) + len(current) > 2 * self.limit or len(self.done) + len(current) > 2 * self.limit:
            # K4: re-baseline instead of forgetting everything, so files already present are
            # not re-analyzed one by one for hours.
            self.state.clear()
            self.done = dict(current)
            self.coverage_incomplete = True
        ready = []
        for rel, sig in current.items():
            if is_partial(rel, names):
                self.state.pop(rel, None)
                continue
            prev = self.state.get(rel)
            if prev and prev[0] == sig:
                count, first = prev[1] + 1, prev[2]
            else:
                self.seq += 1
                count, first = 1, self.seq
            self.state[rel] = (sig, count, first)
            if rel in self.threats:
                # Already reported as a threat: its metadata may keep changing while the
                # Defender blocks or remediates it. Report once; the alert stays pending.
                continue
            if count >= self.stable_polls and self.done.get(rel) != sig:
                ready.append((first, rel, sig))
        if not ready:
            return []
        _, rel, sig = min(ready)  # at most one expensive analysis per poll, oldest first
        path = self.folder / rel
        result = self.analyzer(path)
        try:
            st = os.stat(path)
            changed = (st.st_size, st.st_mtime_ns) != sig
        except OSError:
            changed = True
        if changed and result.get("verdict") == "threat_detected":
            # The Defender usually blocks or removes a detected file; that is not a reason to
            # analyze it again and raise a duplicate critical alert (seen in VM-HYDRA-01).
            self.done[rel] = sig
            self.threats.add(rel)
        elif changed:  # post-inspection recheck (from PR #6): result is void, analyze again later
            if result.get("verdict") != "threat_detected":
                result["verdict"] = "inconclusive"
                result["alerts"] = [a for a in result.get("alerts", []) if a.code != "download_checked"]
            result["status"] = "changed_after_inspection"
            self.state.pop(rel, None)
        else:
            self.done[rel] = sig
            if result.get("verdict") == "threat_detected":
                self.threats.add(rel)
        result.setdefault("file", rel)
        result["completion"] = "apparently_stable_not_confirmed"
        return [result]

    @property
    def pending(self):
        return sum(1 for rel, (sig, _, _) in self.state.items() if self.done.get(rel) != sig)


def coverage_alert():
    return Alert(ATTENTION, "monitor_coverage_incomplete", "Monitoramento incompleto",
                 "Nem todos os arquivos da pasta puderam ser vistos (limite de itens, links ou permissão).",
                 "Arquivos fora da cobertura não são verificados.",
                 "Escolha uma pasta só para downloads de jogos, sem atalhos ou links dentro.", "monitor")


def watch(folder, interval=5, cycles=None, on_cycle=None, **kw):
    w = DownloadWatcher(folder, **kw)
    n, warned = 0, False
    while cycles is None or n < cycles:
        if on_cycle is not None:
            on_cycle()
        results = w.poll()
        if w.coverage_incomplete and not warned:
            warned = True
            yield {"file": "(monitor)", "verdict": "n/a", "alerts": [coverage_alert()]}
        elif not w.coverage_incomplete:
            warned = False
        for result in results:
            yield result
        n += 1
        if cycles is None or n < cycles:
            time.sleep(interval)
