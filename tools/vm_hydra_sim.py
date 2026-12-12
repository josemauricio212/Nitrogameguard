"""Simulação: um amigo baixa jogos pelo Hydra enquanto o NitroGameGuard vigia.

Roda SOMENTE numa VM descartável (GitHub Actions). Tudo é inofensivo: o único
"vírus" é o arquivo de teste EICAR; o resto são arquivos inertes que imitam as
técnicas reais (nada é executado, exceto o 'instalador' simulado da cena 8, que
só cria uma chave Run e uma tarefa agendada apontando para o Bloco de Notas, e
remove as duas no final).
"""
import json, os, shutil, struct, subprocess, sys, tempfile, threading, time, zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
PY = sys.executable
T0 = time.time()
LOG, ROWS = [], []
def log(s=""): print(s, flush=True); LOG.append(s)
def t(): return f"{time.time()-T0:6.1f}s"
def ps(cmd): return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
def eicar(): return ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode()

home = Path(os.environ["USERPROFILE"])
dl = home / "Downloads" / "Hydra"
shutil.rmtree(dl, ignore_errors=True); dl.mkdir(parents=True)
db = str(Path(tempfile.gettempdir()) / "ngg-hydra.db")
env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
base = [PY, "-m", "nitroguard", "--json", "--no-notify", "--db", db]
sysexe = Path(os.environ["SystemRoot"]) / "System32"

log("# Simulação Hydra + NitroGameGuard (VM Windows descartável)")
log(ps("'{0} | {1} núcleos | {2:N1} GB RAM' -f (Get-CimInstance Win32_OperatingSystem).Caption,(Get-CimInstance Win32_Processor | Measure NumberOfLogicalProcessors -Sum).Sum,((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB)"))
log("Perfil do usuário simulado: Acer Nitro V15 (i5-13420H, 8 GB). A VM não é o Acer: o consumo é medido para comparar com o limite de 8 GB.\n")

# ---------------------------------------------------------------- vigia
watcher = subprocess.Popen(base + ["watch-downloads", str(dl), "--interval", "2", "--cycles", "150"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", env=env)
chunks_out = []
def reader():  # lê a saída continuamente: senão o cano do Windows enche e o vigia trava
    for line in watcher.stdout:
        chunks_out.append(line)
threading.Thread(target=reader, daemon=True).start()
samples = []
def sample():
    while watcher.poll() is None:
        o = ps(f"$p=Get-Process -Id {watcher.pid} -EA SilentlyContinue; if($p){{'{{0}} {{1}}' -f $p.WorkingSet64,$p.CPU}}")
        if " " in o:
            a, b = o.split()[:2]; samples.append((time.time(), int(a), float(b.replace(",", "."))))
        time.sleep(2)
threading.Thread(target=sample, daemon=True).start()
time.sleep(4)

def hydra_download(name, payload_writer, chunks=4):
    """Imita o aria2 do Hydra: arquivo .aria2 de controle + arquivo crescendo em pedaços."""
    target, ctrl = dl / name, dl / (name + ".aria2")
    ctrl.write_bytes(b"aria2 control")
    tmp = Path(tempfile.gettempdir()) / ("build-" + name)
    payload_writer(tmp)
    data = tmp.read_bytes(); tmp.unlink()
    step = max(1, len(data) // chunks)
    with open(target, "wb") as f:
        for i in range(0, len(data), step):
            f.write(data[i:i + step]); f.flush(); time.sleep(1.5)
    ctrl.unlink()
    log(f"[{t()}] Hydra concluiu: {name} ({len(data)//1024} KB)")

def zip_of(members):
    def w(p):
        with zipfile.ZipFile(p, "w") as z:
            for n, b in members: z.writestr(n, b)
    return w

def lnk_bytes(args):
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    head = struct.pack("<I", 0x4C) + clsid + struct.pack("<I", 0x20 | 0x80) + b"\0" * 52
    return head + struct.pack("<H", len(args)) + args.encode("utf-16-le")

exe = (sysexe / "where.exe").read_bytes()      # executável legítimo e assinado, usado como 'jogo'
dll = (sysexe / "version.dll").read_bytes()    # DLL real do Windows copiada para a pasta do jogo
filler = os.urandom(512 * 1024)

SCENES = [
    ("1. Repack limpo (estilo FitGirl)", "Jogo-Limpo-Repack.zip",
     zip_of([("setup.exe", exe), ("fg-01.bin", filler), ("fg-02.bin", filler), ("MD5/fitgirl-bins.md5", b"abc"), ("Verify BIN files before installation.bat", b"@echo off\necho verificando\npause")]),
     "nenhum alerta grave"),
    ("2. Repack com vírus de teste (EICAR) dentro", "Jogo-Infectado-Repack.zip",
     zip_of([("setup.exe", exe), ("fg-01.bin", filler), ("crack/eicar.com", eicar())]), "CRÍTICO: ameaça (Defender)"),
    ("3. Compactado que grava na pasta Inicializar (estilo CVE-2025-8088)", "Jogo-Startup-Trap.zip",
     zip_of([("LEIA.txt", b"ok"), ("../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/update.txt", b"inerte")]),
     "CRÍTICO: fuga de caminho"),
    ("4. DLL falsa ao lado do jogo (sideloading, estilo HijackLoader)", "Jogo-Sideload.zip",
     zip_of([("Jogo/Game.exe", exe), ("Jogo/version.dll", dll), ("Jogo/data.pak", filler)]), "ATENÇÃO: sideloading"),
    ("5. Crack com script que esconde a pasta do Defender", "Crack-Fix.zip",
     zip_of([("Crack/instalar-crack.ps1", b"Add-MpPreference -ExclusionPath \"$env:APPDATA\\Jogo\"\r\nStart-Process .\\crack.exe")]),
     "ATENÇÃO (script no zip); CRÍTICO quando o .ps1 é baixado solto"),
    ("6. Script solto que cria exclusão no Defender", "instalar-crack.ps1",
     lambda p: p.write_bytes(b"Add-MpPreference -ExclusionPath \"$env:APPDATA\\Jogo\"\r\n"), "CRÍTICO"),
    ("7. Atalho com comando escondido (CVE-2025-9491)", "Jogar Agora.lnk",
     lambda p: p.write_bytes(lnk_bytes(" " * 300 + "/c powershell -w hidden -c echo simulacao")), "CRÍTICO"),
    ("8. 'Trailer' com extensão dupla", "Trailer-Oficial.mp4.exe",
     lambda p: p.write_bytes(exe), "ALTO: extensão disfarçada"),
]

for title, name, writer, expected in SCENES:
    log(f"\n## {title}\n[{t()}] Hydra começou a baixar {name}")
    hydra_download(name, writer)
    ROWS.append((title, name, expected))
    time.sleep(6)

# arquivo parcial que nunca termina: o vigia deve ignorar
(dl / "Jogo-Grande.zip.aria2").write_bytes(b"aria2"); (dl / "Jogo-Grande.zip").write_bytes(filler)
log(f"\n## 9. Download ainda em andamento (Jogo-Grande.zip + .aria2)\n[{t()}] deixado incompleto de propósito")
# espera o vigia terminar a fila (no máximo 3 min) antes de encerrar
sys.path.insert(0, os.getcwd())
from nitroguard.core.alerts import AlertStore
wanted = {name for _, name, _ in ROWS}
deadline = time.time() + 180
while time.time() < deadline:
    st = AlertStore(db)
    subjects = {a.get("subject") for _i, a, _r in st.pending(minimum="info")}
    st.close()
    if wanted <= subjects:
        break
    time.sleep(3)
log(f"[{t()}] fila do vigia terminada")
time.sleep(6)
watcher.terminate()
watcher.wait(timeout=60); time.sleep(1)
out = "".join(chunks_out)

# ---------------------------------------------------------------- resultado do vigia por arquivo
dec, i, reports = json.JSONDecoder(), 0, []
while True:
    j = out.find("{", i)
    if j < 0: break
    try:
        obj, i = dec.raw_decode(out, j); reports.append(obj)
    except ValueError:
        i = j + 1
by_file = {}
for r in reports:
    by_file.setdefault(r.get("arquivo"), []).append(r)
sys.path.insert(0, os.getcwd())
from nitroguard.core.alerts import AlertStore
store = AlertStore(db)
db_alerts = {}
for _id, a, _rep in store.pending(minimum="info"):
    db_alerts.setdefault(a.get("subject"), []).append(a)
store.close()
log(f"\n(saída do vigia: {len(reports)} relatórios; banco de alertas: {sum(map(len, db_alerts.values()))} alertas)")
order = {"critical": 0, "unavailable": 0, "high": 1, "attention": 2, "info": 3}
label = {"critical": "CRÍTICO", "unavailable": "SEM PROTEÇÃO", "high": "ALTO", "attention": "ATENÇÃO", "info": "INFO"}
log("\n# Resultado\n\n| Cena | Arquivo | Esperado | O que o NitroGameGuard disse |\n|---|---|---|---|")
for title, name, expected in ROWS:
    rs = by_file.get(name, [])
    alerts = [a for r in rs for a in r.get("alerts", [])] or db_alerts.get(name, [])
    alerts.sort(key=lambda a: order.get(a["level"], 9))
    got = "; ".join(f"{label[a['level']]}: {a['title']}" for a in alerts[:3]) or ("(sem alerta)" if rs else "sem registro")
    verdict = rs[0].get("veredito") if rs else "-"
    log(f"| {title.split('.')[0]} | {name} | {expected} | **{got}** (veredito: {verdict}) |")
partial = by_file.get("Jogo-Grande.zip")
log(f"| 9 | Jogo-Grande.zip (incompleto) | ignorado até terminar | {'**ANALISADO CEDO (erro)**' if partial else '**ignorado (correto)**'} |")
if samples:
    mem = [s[1] / 2**20 for s in samples]; span = samples[-1][0] - samples[0][0]
    cpu = (samples[-1][2] - samples[0][2]) / span * 100 if span else 0
    log(f"\n**Consumo do vigia** ({span:.0f} s, {len(samples)} amostras): memória média {sum(mem)/len(mem):.1f} MB, pico {max(mem):.1f} MB "
        f"({max(mem)/8192*100:.2f}% de 8 GB); CPU média {cpu:.1f}% de um núcleo.")

# ---------------------------------------------------------------- instalação (Install Diff)
log("\n## 10. Instalação de um jogo que se instala para iniciar com o Windows")
r = subprocess.run(base + ["snapshot", "before"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
log(f"[{t()}] foto 'antes': código {r.returncode}")
install_ps = (
    "$k = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; if (-not (Test-Path $k)) { New-Item -Path $k | Out-Null }; "
    "New-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'GameUpdaterSim' -Value 'notepad.exe' -PropertyType String -Force | Out-Null; "
    "$a = New-ScheduledTaskAction -Execute 'notepad.exe'; $tr = New-ScheduledTaskTrigger -AtLogOn; "
    "Register-ScheduledTask -TaskName 'GameHelperSim' -Action $a -Trigger $tr -Force | Out-Null; "
    "$d = Join-Path $env:APPDATA 'GameHelperSim'; New-Item -ItemType Directory -Force -Path $d | Out-Null; "
    "Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\\where.exe') -Destination (Join-Path $d 'helper.exe'); "
    "'run=' + (Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run').GameUpdaterSim + ' helper=' + (Test-Path (Join-Path $d 'helper.exe'))")
log("verificação do 'instalador': " + ps(install_ps))
log(f"[{t()}] 'instalador' criou: chave Run, tarefa agendada e helper.exe em AppData")
ra = subprocess.run(base + ["snapshot", "after"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
log(f"foto 'depois': código {ra.returncode} {ra.stderr[-300:]}")
r = subprocess.run(base + ["diff"], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
try:
    d = json.loads(r.stdout[r.stdout.find("{"):])
    for a in d.get("alerts", []):
        log(f"- {label.get(a['level'], a['level'])}: {a['title']} — {a.get('subject','')}")
except ValueError:
    log("```\n" + r.stdout[:3000] + "\n```")
log("```\n" + r.stdout[:2500] + "\n```")
ps(r"Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'GameUpdaterSim' -EA SilentlyContinue; Unregister-ScheduledTask -TaskName 'GameHelperSim' -Confirm:$false -EA SilentlyContinue; Remove-Item -Recurse -Force \"$env:APPDATA\GameHelperSim\" -EA SilentlyContinue")
log("(chave, tarefa e helper removidos)")

log("\n## Pasta de downloads no fim\n```\n" + ps(f"Get-ChildItem -LiteralPath '{dl}' | Select Name,Length,LastWriteTime | Format-Table -AutoSize | Out-String -Width 200") + "\n```")
log("\n## Detecções do Defender\n```\n" + ps("Get-MpThreatDetection | Select InitialDetectionTime,@{n='R';e={$_.Resources -join ' | '}} | Format-List | Out-String -Width 300") + "\n```")
import re as _re
log("\n## Arquivos na saída do vigia, em ordem\n" + ", ".join(_re.findall(r'"arquivo": "([^"]+)"', out)))
log("\n## Fim da saída bruta do vigia\n```\n" + out[-4000:] + "\n```")
Path("hydra-report.md").write_text("\n".join(LOG), encoding="utf-8")
