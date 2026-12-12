"""Teste em máquina Windows descartável (GitHub Actions). NÃO usar no PC pessoal sem ler.

Usa apenas o arquivo de teste EICAR (inofensivo, padrão da indústria). Não altera Defender,
firewall nem exclusões. Gera vm-report.md e gui.png na pasta atual.
"""
import json, os, subprocess, sys, tempfile, threading, time, zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
PY = sys.executable
OUT = []
def log(s=""): print(s, flush=True); OUT.append(s)

def run(args, timeout=240):
    t = time.time()
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        return r.returncode, (r.stdout + r.stderr).strip(), time.time() - t
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT", time.time() - t

def ps(script): return run(["powershell", "-NoProfile", "-Command", script])

def section(title, args, timeout=240):
    code, out, dt = run(args, timeout)
    log(f"\n### {title}\n`{' '.join(a if ' ' not in a else repr(a) for a in args[2:])}` → código {code}, {dt:.1f}s\n```\n{out[:3000]}\n```")
    return out

def eicar():  # montado em partes para não ficar literal no repositório
    return ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode()

log("# NitroGameGuard · teste na VM Windows (GitHub Actions)")
log(f"\n### Sistema\n```\n{ps('(Get-CimInstance Win32_OperatingSystem).Caption + \" \" + (Get-CimInstance Win32_OperatingSystem).Version + \" | RAM GB: \" + [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)')[1]}\n```")
section("Defender bruto", ["powershell", "-NoProfile", "-Command",
    "Get-MpComputerStatus | Select AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge,AMProductVersion | Format-List | Out-String"])
section("Token (admin?)", ["powershell", "-NoProfile", "-Command", "whoami /groups | Select-String 'S-1-5-32-544'"])
db = str(Path(tempfile.gettempdir()) / "ngg-vm.db")
base = [PY, "-m", "nitroguard", "--json", "--no-notify", "--db", db]
section("Preferências do Defender (diagnóstico da VM)", ["powershell", "-NoProfile", "-Command",
    "Get-MpPreference | Select DisableArchiveScanning,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,@{n='ExclusionPath';e={$_.ExclusionPath -join ' ; '}},@{n='ExclusionExtension';e={$_.ExclusionExtension -join ' ; '}} | Format-List | Out-String"])
section("health", base + ["health"])
section("personal (conta admin, P6)", base + ["personal"])
section("execution", base + ["execution"])

dl = Path(tempfile.gettempdir()) / "ngg-downloads"; dl.mkdir(exist_ok=True)
# 1) watcher rodando + medição de recursos; o .zip com EICAR "chega" durante a vigia
watcher = subprocess.Popen(base + ["watch-downloads", str(dl), "--interval", "2", "--cycles", "25"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
samples = []
def sample():
    while watcher.poll() is None:
        c, o, _ = ps(f"$p=Get-Process -Id {watcher.pid} -EA SilentlyContinue; if($p){{'{{0}} {{1}}' -f $p.WorkingSet64,$p.CPU}}")
        if o and " " in o:
            ws, cpu = o.split()[:2]; samples.append((time.time(), int(ws), float(cpu.replace(',', '.') or 0)))
        time.sleep(2)
th = threading.Thread(target=sample, daemon=True); th.start()
time.sleep(5)
zpath = dl / "jogo-teste.zip"
try:
    tmpz = Path(tempfile.gettempdir()) / "eicar-build.zip"
    with zipfile.ZipFile(tmpz, "w") as z: z.writestr("setup/eicar.com", eicar())
    os.replace(tmpz, zpath); log(f"\nEICAR dentro de .zip criado em t=5s: {zpath.exists()}")
except OSError as e:
    log(f"\nCriação do .zip bloqueada: {e}")
wout, _ = watcher.communicate(timeout=180); th.join(5)
log(f"\n### watch-downloads (EICAR em .zip chegando durante a vigia)\n```\n{wout[:4000]}\n```")
if samples:
    mem = [s[1] / 2**20 for s in samples]; span = samples[-1][0] - samples[0][0]
    cpu = (samples[-1][2] - samples[0][2]) / span * 100 if span > 0 else 0
    log(f"\n### Consumo do vigia ({len(samples)} amostras em {span:.0f}s)\nMemória: média {sum(mem)/len(mem):.1f} MB, pico {max(mem):.1f} MB · CPU média {cpu:.1f}% de 1 núcleo")
else:
    log("\n### Consumo: N/D (sem amostras)")

# controle: EICAR solto (sem .zip), fora de Temp
ctl_dir = Path(os.environ.get("USERPROFILE", ".")) / "Documents" / "ngg-ctl"; ctl_dir.mkdir(parents=True, exist_ok=True)
ctl = ctl_dir / "eicar-solto.com"
try: ctl.write_bytes(eicar()); time.sleep(4)
except OSError as e: log(f"controle bloqueado na escrita: {e}")
log(f"\n(controle existe após 4s: {ctl.exists()})")
if ctl.exists(): section("scan do EICAR solto (controle)", base + ["scan", str(ctl)])
zc = ctl_dir / "jogo-docs.zip"
try:
    with zipfile.ZipFile(zc, "w") as z: z.writestr("eicar.com", eicar())
except OSError as e: log(f"zip em Documents bloqueado: {e}")
if zc.exists(): section("scan do .zip fora de Temp", base + ["scan", str(zc)])
# 2) scan direto, em .zip novo
z2 = dl / "jogo-teste-2.zip"
try:
    with zipfile.ZipFile(z2, "w") as z: z.writestr("eicar.com", eicar())
except OSError as e: log(f"z2 bloqueado: {e}")
log(f"\n(z2 existe antes do scan: {z2.exists()})")
section("scan direto do .zip (K2)", base + ["scan", str(z2)])
section("Detecções recentes do Defender", ["powershell", "-NoProfile", "-Command",
    "Get-MpThreatDetection | Sort InitialDetectionTime -Desc | Select -First 5 ThreatID,InitialDetectionTime,@{n='Resources';e={$_.Resources -join ' | '}} | Format-List | Out-String"])
section("alertas gravados", base + ["alerts"])

# 3) interface gráfica + captura de tela
gui = subprocess.Popen([PY, "-m", "nitroguard", "--no-notify", "--db", db, "gui"])
time.sleep(8)
cap = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
       "$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;$i=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
       "$g=[System.Drawing.Graphics]::FromImage($i);$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size);"
       f"$i.Save('{Path('gui.png').resolve()}');'ok'")
log(f"\n### Interface\nAberta: {gui.poll() is None} · captura: {ps(cap)[1][-200:]}")
gui.kill()
try:  # imagem reduzida em base64 no log, porque o artefato pode não ser baixável
    small = ("Add-Type -AssemblyName System.Drawing;$i=[System.Drawing.Image]::FromFile('" + str(Path('gui.png').resolve()) + "');"
             "$s=New-Object System.Drawing.Bitmap $i,($i.Width/2),($i.Height/2);$s.Save('" + str(Path('gui-small.jpg').resolve()) + "',[System.Drawing.Imaging.ImageFormat]::Jpeg);'ok'")
    ps(small)
    import base64
    print("GUI-B64-BEGIN"); print(base64.b64encode(Path("gui-small.jpg").read_bytes()).decode()); print("GUI-B64-END", flush=True)
except Exception as e:
    log(f"miniatura: {e}")
Path("vm-report.md").write_text("\n".join(OUT), encoding="utf-8")
