"""Comparação na VM descartável: monitor original (legacy) x fila do PR #26 (--queue-db).

Mesmos cenários inofensivos para os dois (EICAR + arquivos inertes), mais:
troca de arquivo com o mesmo nome, troca durante a análise, queda do processo
logo após um download e download feito com o vigia desligado.
"""
import json, os, shutil, struct, subprocess, sys, tempfile, threading, time, zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
PY = sys.executable
LOG = []
def log(s=""): print(s, flush=True); LOG.append(s)
def ps(cmd): return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
def eicar(): return ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode()
def lnk_bytes(args):
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    return struct.pack("<I", 0x4C) + clsid + struct.pack("<I", 0xA0) + b"\0" * 52 + struct.pack("<H", len(args)) + args.encode("utf-16-le")
def zbytes(members):
    p = Path(tempfile.mktemp(suffix=".zip"))
    with zipfile.ZipFile(p, "w") as z:
        for n, b in members: z.writestr(n, b)
    data = p.read_bytes(); p.unlink(); return data

sysexe = Path(os.environ["SystemRoot"]) / "System32"
EXE, DLL, FILL = (sysexe / "where.exe").read_bytes(), (sysexe / "version.dll").read_bytes(), os.urandom(512 * 1024)
CLEAN = zbytes([("setup.exe", EXE), ("fg-01.bin", FILL), ("fg-02.bin", FILL)])
TRAP = zbytes([("LEIA.txt", b"ok"), ("../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.txt", b"inerte")])
BIGCLEAN = zbytes([("setup.exe", EXE)] + [(f"fg-{i:02}.bin", os.urandom(1024 * 1024)) for i in range(6)])
SCENES = [  # (id, nome, bytes, esperado: nível mínimo)
    ("1", "Jogo-Limpo-Repack.zip", CLEAN, "info"),
    ("2", "Jogo-Infectado-Repack.zip", zbytes([("setup.exe", EXE), ("fg-01.bin", FILL), ("crack/eicar.com", eicar())]), "critical"),
    ("3", "Jogo-Startup-Trap.zip", TRAP, "critical"),
    ("4", "Jogo-Sideload.zip", zbytes([("Jogo/Game.exe", EXE), ("Jogo/version.dll", DLL), ("Jogo/data.pak", FILL)]), "attention"),
    ("5", "Crack-Fix.zip", zbytes([("Crack/instalar-crack.ps1", b"Add-MpPreference -ExclusionPath \"$env:APPDATA\\Jogo\"")]), "attention"),
    ("6", "instalar-crack.ps1", b"Add-MpPreference -ExclusionPath \"$env:APPDATA\\Jogo\"\r\n", "critical"),
    ("7", "Jogar Agora.lnk", lnk_bytes(" " * 300 + "/c powershell -w hidden -c echo simulacao"), "critical"),
    ("8", "Trailer-Oficial.mp4.exe", EXE, "high"),
]
RANK = {"info": 0, "attention": 1, "high": 2, "critical": 3, "unavailable": 3}
LABEL = {"info": "INFO", "attention": "ATENÇÃO", "high": "ALTO", "critical": "CRÍTICO", "unavailable": "SEM PROTEÇÃO"}

def hydra(dl, name, data, chunks=4):
    ctrl = dl / (name + ".aria2"); ctrl.write_bytes(b"aria2")
    step = max(1, len(data) // chunks)
    with open(dl / name, "wb") as f:
        for i in range(0, len(data), step):
            f.write(data[i:i + step]); f.flush(); time.sleep(1.2)
    ctrl.unlink()
    return time.time()

class Watcher:
    def __init__(self, mode, dl, db, qdb):
        cmd = [PY, "-m", "nitroguard", "--json", "--no-notify", "--db", db, "watch-downloads", str(dl), "--interval", "2"]
        if mode == "fila":
            cmd += ["--queue-db", qdb]
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", env=env)
        self.lines, self.samples = [], []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._sample, daemon=True).start()
    def _read(self):
        for line in self.p.stdout: self.lines.append((time.time(), line))
    def _sample(self):
        while self.p.poll() is None:
            o = ps(f"$p=Get-Process -Id {self.p.pid} -EA SilentlyContinue; if($p){{'{{0}} {{1}} {{2}}' -f $p.WorkingSet64,$p.CPU,$p.Threads.Count}}")
            if o.count(" ") >= 2:
                a, b, c = o.split()[:3]; self.samples.append((time.time(), int(a), float(b.replace(",", ".")), int(c)))
            time.sleep(2)
    def kill(self):
        self.p.kill(); self.p.wait(30)
    def stop(self):
        self.p.terminate(); self.p.wait(30)

def reports(lines):
    out, buf, t0 = [], [], None
    for ts, line in lines:
        if line.startswith("{"): buf, t0 = [line], ts
        elif buf:
            buf.append(line)
            if line.startswith("}"):
                try:
                    r = json.loads("".join(buf)); r["_t"] = t0; out.append(r)
                except ValueError:
                    pass
                buf = []
    return out

def final_for(mode, rs, name):
    mine = [r for r in rs if r.get("arquivo") == name]
    if mode == "fila":
        return [r for r in mine if r.get("stage") == "deep"]
    return mine

def wait_final(mode, w, names, timeout=150):
    end = time.time() + timeout
    while time.time() < end:
        rs = reports(w.lines)
        if all(final_for(mode, rs, n) for n in names): return True
        time.sleep(2)
    return False

def run(mode):
    root = Path(tempfile.mkdtemp(prefix=f"ngg-{mode}-"))
    dl = Path(os.environ["USERPROFILE"]) / "Downloads" / f"Hydra-{mode}"
    shutil.rmtree(dl, ignore_errors=True); dl.mkdir(parents=True)
    db, qdb = str(root / "alerts.db"), str(root / "queue.db")
    res, done_at, all_lines, all_samples = {}, {}, [], []
    t_start = time.time()
    w = Watcher(mode, dl, db, qdb); time.sleep(5)
    for sid, name, data, _ in SCENES:
        done_at[name] = hydra(dl, name, data); time.sleep(3)
    (dl / "Jogo-Grande.zip.aria2").write_bytes(b"aria2"); (dl / "Jogo-Grande.zip").write_bytes(FILL)
    ok = wait_final(mode, w, [n for _, n, _, _ in SCENES])
    # 11: troca com o mesmo nome depois de analisado (limpo -> armadilha)
    done_at["T1"] = hydra(dl, "Jogo-Troca.zip", CLEAN); wait_final(mode, w, ["Jogo-Troca.zip"], 90)
    n_before = len(reports(w.lines)); done_at["T2"] = hydra(dl, "Jogo-Troca.zip", TRAP)
    end = time.time() + 90
    while time.time() < end and not any(r.get("arquivo") == "Jogo-Troca.zip" and any(a["level"] == "critical" for a in r["alerts"]) for r in reports(w.lines)[n_before:]):
        time.sleep(2)
    # 12: troca durante a análise (grande limpo -> armadilha 3 s depois)
    n12 = len(reports(w.lines)); hydra(dl, "Jogo-Corrida.zip", BIGCLEAN, chunks=2); time.sleep(3)
    tmp = dl.parent / "tmp-corrida.zip"; tmp.write_bytes(TRAP); os.replace(tmp, dl / "Jogo-Corrida.zip")
    done_at["Jogo-Corrida.zip"] = time.time()
    end = time.time() + 120
    while time.time() < end and not any(r.get("arquivo") == "Jogo-Corrida.zip" and any(a["level"] == "critical" for a in r["alerts"]) for r in reports(w.lines)[n12:]):
        time.sleep(2)
    all_lines += w.lines; all_samples += w.samples
    # 13: queda do processo 1 s depois de um download terminar
    done_at["Jogo-Queda.zip"] = hydra(dl, "Jogo-Queda.zip", TRAP); time.sleep(1); w.kill()
    # 14: download terminado com o vigia desligado
    done_at["Jogo-Offline.zip"] = hydra(dl, "Jogo-Offline.zip", TRAP)
    w = Watcher(mode, dl, db, qdb)
    wait_final(mode, w, ["Jogo-Queda.zip", "Jogo-Offline.zip"], 60)
    time.sleep(4); w.stop()
    all_lines += w.lines; all_samples += w.samples
    rs = reports(all_lines)
    return rs, done_at, all_samples, time.time() - t_start, ok

def summarize(mode, rs, done_at):
    rows = {}
    names = [n for _, n, _, _ in SCENES] + ["Jogo-Grande.zip", "Jogo-Troca.zip", "Jogo-Corrida.zip", "Jogo-Queda.zip", "Jogo-Offline.zip"]
    for n in names:
        mine = [r for r in rs if r.get("arquivo") == n]
        alerts = [a for r in mine for a in r.get("alerts", [])]
        top = max((a["level"] for a in alerts), key=lambda l: RANK[l], default=None)
        crit = [a for a in alerts if a["level"] == "critical"]
        crit_codes = [a["code"] for a in crit]
        dup = len(crit_codes) - len(set(crit_codes))
        first = min((r["_t"] for r in mine), default=None)
        lat = (first - done_at[n]) if first and n in done_at else None
        rows[n] = {"top": top, "reports": len(mine), "dup_crit": dup, "latency": lat,
                   "stages": sorted({r.get("stage", "-") for r in mine}),
                   "codes": sorted({a["code"] for a in alerts})}
    return rows

def mem(samples):
    if not samples: return "N/D"
    m = [s[1] / 2**20 for s in samples]; th = max(s[3] for s in samples)
    span = samples[-1][0] - samples[0][0]
    return f"média {sum(m)/len(m):.1f} MB, pico {max(m):.1f} MB, até {th} threads"

log("# Comparação: monitor original x fila (PR #26) — VM Windows descartável")
log(ps("'{0} | {1} núcleos | {2:N1} GB' -f (Get-CimInstance Win32_OperatingSystem).Caption,(Get-CimInstance Win32_Processor | Measure NumberOfLogicalProcessors -Sum).Sum,((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB)"))
results = {}
for mode in ("original", "fila"):
    log(f"\n[{mode}] executando...")
    rs, done_at, samples, total, ok = run(mode)
    results[mode] = (summarize(mode, rs, done_at), samples, total, ok, rs)
    log(f"[{mode}] {len(rs)} relatórios em {total:.0f}s; 8 cenas concluídas no prazo: {ok}")

EXPECT = {n: e for _, n, _, e in SCENES}
EXPECT.update({"Jogo-Grande.zip": "ignorado", "Jogo-Troca.zip": "critical (2ª versão)", "Jogo-Corrida.zip": "critical",
               "Jogo-Queda.zip": "critical", "Jogo-Offline.zip": "critical"})
def cell(r, exp):
    if r["reports"] == 0:
        return "—" if exp == "ignorado" else "**PERDIDO**"
    s = LABEL.get(r["top"], "sem alerta")
    extra = []
    if r["dup_crit"]: extra.append(f"{r['dup_crit']} CRÍTICO duplicado")
    if r["latency"] is not None: extra.append(f"{r['latency']:.0f}s")
    return s + (" (" + ", ".join(extra) + ")" if extra else "")
log("\n| Cenário | Esperado | Original | Fila (#26) |\n|---|---|---|---|")
for n in EXPECT:
    log(f"| {n} | {EXPECT[n]} | {cell(results['original'][0][n], EXPECT[n])} | {cell(results['fila'][0][n], EXPECT[n])} |")
log(f"\n**Memória do vigia** — original: {mem(results['original'][1])}; fila: {mem(results['fila'][1])}")
log("\n## Códigos de alerta por arquivo (fila)")
for n, r in results["fila"][0].items():
    log(f"- {n}: etapas {r['stages']}, {r['reports']} relatórios, códigos {r['codes']}")
log("\n## Códigos de alerta por arquivo (original)")
for n, r in results["original"][0].items():
    log(f"- {n}: {r['reports']} relatórios, códigos {r['codes']}")
Path("compare-report.md").write_text("\n".join(LOG), encoding="utf-8")
