"""Install Diff: compare the system before and after running an installer.

Run `guard snapshot before`, install the game, then `guard snapshot after`
and `guard diff`. Everything is read-only and runs without elevation; items
that need admin to read (such as Defender exclusions on recent versions)
are reported as unknown instead of guessed.
"""
import json
import os
import time
from pathlib import Path
from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, Alert
from nitroguard.windows.powershell import ps

BINARY_EXT = {".exe", ".dll", ".scr", ".com", ".ps1", ".bat", ".cmd", ".vbs", ".js"}
MAX_BINARIES = 20000
AGGREGATE_OVER = 15

STATE_PS = r"""
$o = [ordered]@{}
try {
  $s = Get-MpComputerStatus -ErrorAction Stop
  $o.defender = [ordered]@{ AMRunningMode = [string]$s.AMRunningMode; AntivirusEnabled = [bool]$s.AntivirusEnabled
    RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled; IsTamperProtected = [bool]$s.IsTamperProtected }
} catch { $o.defender = $null }
try {
  $p = Get-MpPreference -ErrorAction Stop
  $o.exclusions = [ordered]@{ paths = @($p.ExclusionPath | Where-Object { $_ }); processes = @($p.ExclusionProcess | Where-Object { $_ })
    extensions = @($p.ExclusionExtension | Where-Object { $_ }) }
} catch { $o.exclusions = $null }
try {
  $t = [ordered]@{}
  foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
    $t[$task.TaskPath + $task.TaskName] = (@($task.Actions | ForEach-Object { [string]$_.Execute }) -join ';')
  }
  $o.tasks = $t
} catch { $o.tasks = $null }
$o | ConvertTo-Json -Compress -Depth 5
"""


def _registry_values(hive, path):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(hive, path) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                out[name] = str(value)
                i += 1
    except OSError:
        pass
    return out


def read_autoruns():
    if os.name != "nt":
        return None
    import winreg
    keys = [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]
    paths = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
             r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"]
    out = {}
    for hive, label in keys:
        for path in paths:
            for name, value in _registry_values(hive, path).items():
                out[f"{label}\\{path}\\{name}"] = value
    return out


def read_services():
    if os.name != "nt":
        return None
    import winreg
    out = {}
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, name) as k:
                        out[name] = str(winreg.QueryValueEx(k, "ImagePath")[0])
                except OSError:
                    continue
    except OSError:
        return None
    return out


def startup_dirs():
    dirs = []
    if os.environ.get("APPDATA"):
        dirs.append(Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup")
    if os.environ.get("PROGRAMDATA"):
        dirs.append(Path(os.environ["PROGRAMDATA"]) / "Microsoft/Windows/Start Menu/Programs/StartUp")
    return dirs


def list_startup(dirs=None):
    out = []
    for d in (startup_dirs() if dirs is None else dirs):
        try:
            out += [str(p) for p in Path(d).iterdir() if p.is_file()]
        except OSError:
            continue
    return sorted(out)


def binary_roots():
    roots = []
    for var, depth in (("APPDATA", 2), ("LOCALAPPDATA", 2), ("TEMP", 1)):
        if os.environ.get(var):
            roots.append((Path(os.environ[var]), depth))
    return roots


def list_binaries(roots=None, limit=MAX_BINARIES):
    """Executables up to a small depth under AppData/Temp: {path: [size, mtime_ns]}."""
    out = {}
    for root, depth in (binary_roots() if roots is None else roots):
        stack = [(Path(root), 0)]
        while stack and len(out) < limit:
            folder, level = stack.pop()
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)
                    if getattr(st, "st_file_attributes", 0) & 1024:
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if level < depth:
                            stack.append((Path(e.path), level + 1))
                    elif Path(e.name).suffix.lower() in BINARY_EXT:
                        out[e.path] = [st.st_size, st.st_mtime_ns]
                except OSError:
                    continue
    return out


def _unreadable(values):
    return any(str(v).strip().upper().startswith("N/A") for v in values)


def take_snapshot(ps_fn=ps):
    result = ps_fn(STATE_PS, timeout=120)
    state = {}
    if result.get("status") == "ok":
        try:
            state = json.loads(result["output"]) or {}
        except (ValueError, KeyError):
            state = {}
    excl = state.get("exclusions")
    if isinstance(excl, dict) and _unreadable(sum((list(v or []) for v in excl.values()), [])):
        excl = None  # Recent Defender versions hide exclusions from non-admin users.
    return {"taken": time.strftime("%Y-%m-%dT%H:%M:%S"), "defender": state.get("defender"),
            "exclusions": excl, "tasks": state.get("tasks"), "run": read_autoruns(),
            "services": read_services(), "startup": list_startup(), "binaries": list_binaries()}


def snapshot_dir():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    d = Path(base) / "NitroGameGuard" / "snapshots"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save(snapshot, name):
    if name not in {"before", "after"}:
        raise ValueError("snapshot name must be before or after")
    path = snapshot_dir() / f"{name}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return path


def load(name):
    return json.loads((snapshot_dir() / f"{name}.json").read_text(encoding="utf-8"))


def _new_keys(before, after):
    if not isinstance(before, dict) or not isinstance(after, dict):
        return []
    return sorted(set(after) - set(before))


def diff(before, after):
    """Pure comparison. Returns a list of Alert, most severe first."""
    out = []
    b_def, a_def = before.get("defender") or {}, after.get("defender") or {}
    if b_def and a_def:
        if b_def.get("RealTimeProtectionEnabled") and not a_def.get("RealTimeProtectionEnabled"):
            out.append(Alert(CRITICAL, "realtime_turned_off", "Proteção em tempo real foi desligada",
                             "A proteção em tempo real estava ligada antes da instalação e agora está desligada.",
                             "Malwares desligam o antivírus para agir sem ser vistos.",
                             "Não abra o jogo. Religue a proteção e rode uma verificação completa do Defender."))
        if b_def.get("IsTamperProtected") and not a_def.get("IsTamperProtected"):
            out.append(Alert(CRITICAL, "tamper_turned_off", "Proteção contra adulteração foi desligada",
                             "A proteção contra adulteração foi desligada durante a instalação.",
                             "Isso permite que um programa mude o Defender sem você ver.",
                             "Religue em Segurança do Windows e rode uma verificação completa."))
        if b_def.get("AMRunningMode") == "Normal" and a_def.get("AMRunningMode") != "Normal":
            out.append(Alert(CRITICAL, "defender_mode_changed", "Defender deixou de ser o antivírus ativo",
                             f"Modo mudou para {a_def.get('AMRunningMode')}.", "O Defender parou de proteger em tempo real.",
                             "Verifique se algum antivírus foi instalado sem você pedir."))
    b_ex, a_ex = before.get("exclusions"), after.get("exclusions")
    if isinstance(b_ex, dict) and isinstance(a_ex, dict):
        for kind in ("paths", "processes", "extensions"):
            for item in sorted(set(a_ex.get(kind) or []) - set(b_ex.get(kind) or [])):
                out.append(Alert(CRITICAL, "defender_exclusion_added", "Exclusão nova no Defender",
                                 f"Foi adicionada uma exclusão ({kind}): {item}",
                                 "Malwares criam exclusões para o antivírus não verificá-los. Jogo legítimo quase nunca faz isso.",
                                 "Não abra o jogo. Remova a exclusão em Segurança do Windows e rode uma verificação completa.",
                                 str(item)))
    else:
        out.append(Alert(INFO, "exclusions_unreadable", "Exclusões do Defender não verificadas",
                         "Não foi possível ler as exclusões (versões recentes do Defender exigem administrador para isso).",
                         "A verificação mais forte do Install Diff ficou de fora.",
                         "Para conferir manualmente: Segurança do Windows > Proteção contra vírus e ameaças > Exclusões."))
    for key in _new_keys(before.get("run"), after.get("run")):
        out.append(Alert(HIGH, "new_autorun", "Programa novo na inicialização",
                         f"Nova entrada de inicialização: {key} = {after['run'][key]}",
                         "Malwares se registram para rodar toda vez que o Windows liga. Launchers legítimos às vezes também.",
                         "Confira se reconhece o programa. Se não, remova em Gerenciador de Tarefas > Aplicativos de inicialização.",
                         key.rsplit("\\", 1)[-1]))
    for item in sorted(set(after.get("startup") or []) - set(before.get("startup") or [])):
        out.append(Alert(HIGH, "new_startup_file", "Arquivo novo na pasta Inicializar",
                         f"Novo item: {Path(item).name}", "É uma forma de persistência usada por stealers.",
                         "Confira se reconhece. Se não, apague o atalho da pasta Inicializar.", Path(item).name))
    b_t, a_t = before.get("tasks"), after.get("tasks")
    for key in _new_keys(b_t, a_t):
        out.append(Alert(HIGH, "new_task", "Tarefa agendada nova",
                         f"Nova tarefa: {key} → {a_t[key]}", "Tarefas agendadas são usadas por malware para voltar depois.",
                         "Confira no Agendador de Tarefas se reconhece. Se não, desative.", key.rsplit("\\", 1)[-1]))
    if isinstance(b_t, dict) and isinstance(a_t, dict):
        for key in sorted(set(a_t) & set(b_t)):
            if a_t[key] != b_t[key]:
                out.append(Alert(HIGH, "task_changed", "Tarefa agendada alterada",
                                 f"A tarefa {key} passou a executar {a_t[key]}.", "Malware pode sequestrar tarefas existentes.",
                                 "Confira no Agendador de Tarefas.", key.rsplit("\\", 1)[-1]))
    for key in _new_keys(before.get("services"), after.get("services")):
        out.append(Alert(HIGH, "new_service", "Serviço novo do Windows",
                         f"Novo serviço: {key} → {after['services'][key]}",
                         "Serviços rodam com privilégios altos. Anti-cheats legítimos também instalam serviços.",
                         "Confira se o nome corresponde ao jogo ou anti-cheat. Se não reconhecer, peça ajuda antes de abrir o jogo.", key))
    new_bins = _new_keys(before.get("binaries"), after.get("binaries"))
    temp = os.environ.get("TEMP", "").lower()
    in_temp = [p for p in new_bins if temp and p.lower().startswith(temp)]
    in_appdata = [p for p in new_bins if p not in in_temp]
    for paths, level, code, where in ((in_appdata, HIGH, "new_binary_appdata", "AppData"),
                                      (in_temp, ATTENTION, "new_binary_temp", "Temp")):
        if not paths:
            continue
        if len(paths) > AGGREGATE_OVER:
            out.append(Alert(level, code, f"{len(paths)} executáveis novos em {where}",
                             f"Exemplos: {', '.join(Path(p).name for p in paths[:5])}",
                             "Loaders de malware deixam DLLs e EXEs fora da pasta do jogo.",
                             "Rode 'nitroguard scan' nos arquivos que não reconhecer.", where))
        else:
            for p in paths:
                out.append(Alert(level, code, f"Executável novo em {where}", f"Novo arquivo: {Path(p).name}",
                                 "Loaders de malware deixam DLLs e EXEs fora da pasta do jogo.",
                                 "Se não reconhecer, rode 'nitroguard scan' nesse arquivo.", Path(p).name))
    from nitroguard.core.alerts import RANK
    return sorted(out, key=lambda a: -RANK[a.level])
