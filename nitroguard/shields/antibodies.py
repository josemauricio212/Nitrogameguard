"""Anticorpos: inspeção estática de arquivos baixados, sem executar nada.

Cada regra corresponde a uma técnica real de infecção (catálogo em docs/ANTICORPOS.md).
Nada aqui prova que um arquivo é seguro: os anticorpos só procuram sinais conhecidos
e complementam o Defender. Somente leitura, só biblioteca padrão, limites de tamanho.
"""
import re
import struct
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, Alert

MAX_MEMBERS = 20000          # entradas de .zip examinadas
MAX_TEXT_BYTES = 2 * 1024 ** 2   # scripts lidos no máximo até 2 MB
PE_HEADER_BYTES = 64 * 1024

EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".dll"}
SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".cab", ".tar", ".gz"}
DISK_IMAGE_EXT = {".iso", ".img", ".vhd", ".vhdx"}
DOC_LIKE = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".mp4", ".mp3"}
RTLO = "‮"

# DLLs do Windows que um jogo normalmente NÃO precisa trazer na própria pasta.
# Uma cópia ao lado do .exe é o padrão de DLL sideloading (HijackLoader em repacks).
# Carregadores de mods também usam alguns desses nomes, por isso o nível é ATENÇÃO.
SIDELOAD_NAMES = {
    "version.dll", "winmm.dll", "dbghelp.dll", "uxtheme.dll", "cryptbase.dll", "dwmapi.dll",
    "wtsapi32.dll", "profapi.dll", "userenv.dll", "iphlpapi.dll", "winhttp.dll", "wininet.dll",
    "secur32.dll", "sspicli.dll", "dpapi.dll", "propsys.dll", "msimg32.dll", "libcurl.dll",
}

SCRIPT_RULES = [
    # (id, nível, regex, título, porquê)
    ("defender_exclusion", CRITICAL, r"add-mppreference[^\n]*-exclusion(path|process|extension)",
     "Script cria exclusão no Defender",
     "Malware de jogos piratas costuma esconder a própria pasta do antivírus antes de se instalar."),
    ("defender_disable", CRITICAL, r"set-mppreference[^\n]*-disable\w+\s+(\$true|1)",
     "Script tenta desligar proteções do Defender",
     "Programa legítimo não precisa desligar o antivírus."),
    ("encoded_powershell", HIGH, r"powershell[^\n]*\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}",
     "PowerShell com comando codificado", "Código escondido em Base64 é usado para driblar quem lê o script."),
    ("download_exec", HIGH, r"(downloadstring|downloadfile|invoke-webrequest|iwr |curl |wget |bitsadmin|certutil[^\n]*-urlcache)",
     "Script baixa algo da internet", "Instalador de jogo já completo não deveria baixar código extra."),
    ("invoke_expression", HIGH, r"(\biex\b|invoke-expression|frombase64string)",
     "Script executa código montado na hora", "Técnica típica de carregadores de malware."),
    ("persistence_run", HIGH, r"(currentversion\\run|schtasks[^\n]*/create|register-scheduledtask|\\startup\\)",
     "Script se instala para iniciar com o Windows", "Persistência é como o malware volta depois de reiniciar."),
    ("lolbin_proxy", HIGH, r"\b(mshta|regsvr32|rundll32|msbuild|installutil)(\.exe)?\b[^\n]*(http|\\appdata|\\temp|\.dll)",
     "Script usa programa do Windows para rodar código", "Programas assinados do Windows são abusados para disfarçar malware."),
]


def _finding(fid, level, title, what, why, action):
    return {"id": fid, "level": level, "title": title, "what": what, "why": why, "action": action}


def _name_tricks(name):
    """Truques no nome de UM arquivo (do download ou de dentro do compactado)."""
    out = []
    base = PureWindowsPath(name).name
    low = base.lower()
    suffixes = [s.lower() for s in PureWindowsPath(low).suffixes]
    if RTLO in name:
        out.append(_finding("rtlo_name", HIGH, "Nome com caractere invertido",
                            f"{base!r} usa o caractere que inverte o texto (RTLO).",
                            "Faz 'cod.exe' parecer 'exe.doc' na tela.", "Não abra."))
    if len(suffixes) >= 2 and suffixes[-1] in EXEC_EXT | SCRIPT_EXT and suffixes[-2] in DOC_LIKE:
        out.append(_finding("double_extension", HIGH, "Extensão disfarçada",
                            f"{base} parece {suffixes[-2]}, mas é {suffixes[-1]}.",
                            "Truque clássico para fazer um programa parecer documento ou vídeo.", "Não abra."))
    if re.search(r"\s{6,}\.\w{2,4}$", base):
        out.append(_finding("padded_name", HIGH, "Extensão escondida por espaços",
                            f"{base.strip()} tem muitos espaços antes da extensão.",
                            "Empurra o '.exe' para fora da tela.", "Não abra."))
    return out


# ---------------------------------------------------------------- .zip

def inspect_zip(path):
    out = []
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return [_finding("archive_unreadable", ATTENTION, "Compactado ilegível",
                         f"Não foi possível listar o conteúdo ({type(exc).__name__}).",
                         "Arquivo corrompido, protegido ou formato diferente da extensão.",
                         "Deixe o Defender verificar antes de extrair.")]
    if len(infos) > MAX_MEMBERS:
        out.append(_finding("archive_too_many", INFO, "Compactado muito grande",
                            f"{len(infos)} itens; examinados {MAX_MEMBERS}.", "Limite de desempenho.",
                            "Cobertura parcial; o Defender continua sendo a verificação principal."))
        infos = infos[:MAX_MEMBERS]
    names = [i.filename for i in infos]
    lowered = [n.replace("\\", "/").lower() for n in names]
    traversal = [n for n in names if _escapes(n)]
    if traversal:
        out.append(_finding("archive_path_traversal", CRITICAL, "Compactado tenta gravar fora da pasta",
                            f"Itens com caminho de fuga: {', '.join(traversal[:3])}",
                            "Técnica de falhas como a CVE-2025-8088 do WinRAR: coloca malware na pasta Inicializar do Windows.",
                            "Não extraia. Atualize o WinRAR/7-Zip e apague o arquivo."))
    ads = [n for n in names if ":" in (n[2:] if re.match(r"^[a-zA-Z]:", n) else n)]
    if ads:
        out.append(_finding("archive_ads", CRITICAL, "Compactado com fluxo alternativo escondido",
                            f"Nomes com ':' (ADS): {', '.join(ads[:3])}",
                            "Fluxos alternativos (ADS) foram usados para esconder malware em arquivos .rar em 2025.",
                            "Não extraia. Apague o arquivo."))
    if any("start menu/programs/startup" in n or "/startup/" in n for n in lowered):
        out.append(_finding("archive_startup", CRITICAL, "Compactado mira a pasta Inicializar",
                            "Há item destinado à pasta que roda programas ao ligar o PC.",
                            "Persistência: o malware roda toda vez que o Windows inicia.", "Não extraia. Apague o arquivo."))
    encrypted = [i for i in infos if i.flag_bits & 0x1]
    if encrypted:
        out.append(_finding("archive_encrypted", ATTENTION, "Compactado com senha",
                            f"{len(encrypted)} item(ns) protegido(s) por senha.",
                            "O antivírus não consegue ver o que há dentro até você extrair.",
                            "Depois de extrair, deixe o Defender verificar a pasta antes de abrir qualquer coisa."))
    nested = [n for n in lowered if PurePosixPath(n).suffix in ARCHIVE_EXT]
    if nested:
        out.append(_finding("archive_nested", ATTENTION, "Compactado dentro de compactado",
                            f"{len(nested)} compactado(s) interno(s), ex.: {nested[0]}",
                            "Camadas extras já foram usadas para driblar a marca de 'baixado da internet' (CVE-2025-0411 do 7-Zip).",
                            "Use 7-Zip 24.09 ou mais novo e verifique cada camada."))
    images = [n for n in lowered if PurePosixPath(n).suffix in DISK_IMAGE_EXT]
    if images:
        out.append(_finding("archive_disk_image", HIGH, "Imagem de disco dentro do compactado",
                            f"Contém {images[0]}.",
                            "Arquivos .iso/.img/.vhd podem esconder programas da proteção de arquivos baixados.",
                            "Não monte a imagem sem verificar."))
    lnks = [n for n in lowered if n.endswith(".lnk")]
    if lnks:
        out.append(_finding("archive_lnk", HIGH, "Atalho (.lnk) dentro do compactado",
                            f"Contém {lnks[0]}.",
                            "Jogos não vêm com atalhos prontos; atalhos maliciosos rodam comandos escondidos.",
                            "Não abra o atalho."))
    scripts = [n for n in lowered if PurePosixPath(n).suffix in SCRIPT_EXT - {".bat", ".cmd"}]
    if scripts:
        out.append(_finding("archive_script", ATTENTION, "Script dentro do compactado",
                            f"Contém {scripts[0]}.",
                            "Scripts .vbs/.js/.ps1/.hta são muito usados para iniciar infecções.",
                            "Não execute scripts que você não sabe para que servem."))
    sideload = _sideload_pairs(lowered)
    if sideload:
        out.append(_finding("archive_sideload", ATTENTION, "Possível DLL sideloading",
                            f"{sideload[0]} está ao lado de um .exe.",
                            "Repacks infectados usam um .exe legítimo que carrega uma DLL falsa com nome de DLL do Windows (HijackLoader).",
                            "Se não for um carregador de mods que você instalou de propósito, não execute."))
    total = sum(i.file_size for i in infos)
    packed = sum(i.compress_size for i in infos) or 1
    if total > 4 * 1024 ** 3 and total / packed > 200:
        out.append(_finding("archive_bomb", ATTENTION, "Compactado expande demais",
                            f"Comprime {total / packed:.0f}x.", "Pode lotar o disco (zip bomb).", "Não extraia."))
    for n in names:
        tricks = _name_tricks(n)
        if tricks:
            for t in tricks:
                t["id"] = "archive_" + t["id"]
            out.extend(tricks)
            break
    return out


def _escapes(name):
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[a-zA-Z]:", n):
        return True
    return ".." in PurePosixPath(n).parts


def _sideload_pairs(lowered):
    dirs_with_exe = {str(PurePosixPath(n).parent) for n in lowered if n.endswith(".exe")}
    return [n for n in lowered if PurePosixPath(n).name in SIDELOAD_NAMES
            and str(PurePosixPath(n).parent) in dirs_with_exe]


# ---------------------------------------------------------------- .rar (RAR5, só cabeçalhos)

RAR5_SIG = b"Rar!\x1a\x07\x01\x00"
RAR4_SIG = b"Rar!\x1a\x07\x00"
MAX_RAR_HEADERS = 20000


def _vint(buf, off):
    value = shift = 0
    while True:
        if off >= len(buf) or shift > 63:
            raise ValueError("vint truncado")
        b = buf[off]
        off += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, off
        shift += 7


def rar5_entries(path):
    """[(tipo, nome)] dos cabeçalhos de arquivo (2) e de serviço (3). Não descompacta nada.
    Levanta ValueError para formato não suportado; 'encrypted' se os cabeçalhos são cifrados."""
    entries = []
    with open(path, "rb") as f:
        sig = f.read(8)
        if sig[:7] == RAR4_SIG:
            raise ValueError("rar4")
        if sig != RAR5_SIG:
            raise ValueError("assinatura")
        for _ in range(MAX_RAR_HEADERS):
            start = f.tell()
            pre = f.read(4 + 3)
            if len(pre) < 5:
                break
            size, off = _vint(pre, 4)
            f.seek(start + 4)
            hdr = f.read(off - 4 + size)
            if len(hdr) < off - 4 + size:
                break
            pos = off - 4
            htype, pos = _vint(hdr, pos)
            hflags, pos = _vint(hdr, pos)
            if hflags & 0x1:
                _, pos = _vint(hdr, pos)
            data_size = 0
            if hflags & 0x2:
                data_size, pos = _vint(hdr, pos)
            if htype == 4:
                return "encrypted"
            if htype in (2, 3):
                fflags, pos = _vint(hdr, pos)
                _, pos = _vint(hdr, pos)          # tamanho descompactado
                _, pos = _vint(hdr, pos)          # atributos
                if fflags & 0x2:
                    pos += 4
                if fflags & 0x4:
                    pos += 4
                _, pos = _vint(hdr, pos)          # compressão
                _, pos = _vint(hdr, pos)          # SO de origem
                nlen, pos = _vint(hdr, pos)
                name = hdr[pos:pos + nlen].decode("utf-8", "replace")
                entries.append((htype, name, hdr[pos + nlen:]))
            if htype == 5:
                break
            f.seek(start + 4 + (off - 4) + size + data_size)
    return entries


def inspect_rar(path):
    try:
        entries = rar5_entries(path)
    except ValueError as exc:
        if str(exc) == "rar4":
            return [_finding("rar_old_format", INFO, "RAR antigo não inspecionado",
                             "Formato RAR4: o NitroGameGuard não lê esses cabeçalhos.",
                             "Cobertura parcial.", "Use WinRAR 7.13 ou mais novo e deixe o Defender verificar.")]
        return [_finding("archive_unreadable", ATTENTION, "Compactado ilegível",
                         "Cabeçalhos RAR inválidos.", "Arquivo corrompido ou disfarçado.",
                         "Deixe o Defender verificar antes de extrair.")]
    except OSError:
        return []
    if entries == "encrypted":
        return [_finding("archive_encrypted", ATTENTION, "Compactado com senha (nomes cifrados)",
                         "Nem a lista de arquivos pode ser lida sem a senha.",
                         "O antivírus não vê o conteúdo até você extrair.",
                         "Depois de extrair, deixe o Defender verificar a pasta antes de abrir qualquer coisa.")]
    names = [n for t, n, _ in entries if t == 2]
    streams = [rest for t, n, rest in entries if t == 3 and n == "STM"]
    out = []
    bad = [n for n in names if _escapes(n)]
    stream_text = [r.decode("utf-8", "replace") for r in streams]
    stream_escape = [t for t in stream_text if ".." in t or "\\" in t or "/" in t]
    if bad or stream_escape:
        out.append(_finding("archive_path_traversal", CRITICAL, "RAR tenta gravar fora da pasta",
                            f"Caminhos de fuga: {', '.join((bad + ['(fluxo ADS)'] * bool(stream_escape))[:3])}",
                            "É o padrão da CVE-2025-8088 do WinRAR, explorada em 2025-2026 para pôr malware na pasta Inicializar.",
                            "Não extraia. Atualize o WinRAR para 7.13+ e apague o arquivo."))
    elif streams:
        out.append(_finding("archive_ads", HIGH, "RAR com fluxos alternativos (ADS)",
                            f"{len(streams)} fluxo(s) NTFS escondido(s) dentro do compactado.",
                            "Jogos não precisam disso; foi o esconderijo usado na CVE-2025-8088.",
                            "Não extraia com WinRAR antigo. Prefira apagar."))
    if any("start menu/programs/startup" in n.replace("\\", "/").lower() for n in names):
        out.append(_finding("archive_startup", CRITICAL, "Compactado mira a pasta Inicializar",
                            "Há item destinado à pasta que roda programas ao ligar o PC.",
                            "Persistência: o malware roda toda vez que o Windows inicia.", "Não extraia. Apague o arquivo."))
    lowered = [n.replace("\\", "/").lower() for n in names]
    if any(n.endswith(".lnk") for n in lowered):
        out.append(_finding("archive_lnk", HIGH, "Atalho (.lnk) dentro do compactado", "Contém atalho.",
                            "Atalhos maliciosos rodam comandos escondidos.", "Não abra o atalho."))
    if _sideload_pairs(lowered):
        out.append(_finding("archive_sideload", ATTENTION, "Possível DLL sideloading",
                            f"{_sideload_pairs(lowered)[0]} está ao lado de um .exe.",
                            "Repacks infectados usam DLL falsa com nome de DLL do Windows (HijackLoader).",
                            "Se não for um carregador de mods que você instalou de propósito, não execute."))
    for n in names:
        tricks = _name_tricks(n)
        if tricks:
            for t in tricks:
                t["id"] = "archive_" + t["id"]
            out.extend(tricks)
            break
    return out


# ---------------------------------------------------------------- .lnk

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


def inspect_lnk(path):
    try:
        data = Path(path).read_bytes()[:256 * 1024]
    except OSError:
        return []
    if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C or data[4:20] != LNK_CLSID:
        return [_finding("lnk_malformed", ATTENTION, "Atalho fora do padrão", "Cabeçalho de atalho inválido.",
                         "Pode ser outro tipo de arquivo com extensão .lnk.", "Não abra.")]
    args = _lnk_arguments(data)
    out = [_finding("lnk_present", ATTENTION, "Atalho baixado da internet",
                    "Atalhos podem executar qualquer comando ao serem abertos.",
                    "Jogos não são distribuídos como atalho.", "Não abra atalhos baixados.")]
    if args is None:
        return out
    low = args.lower()
    if len(args) > 260 or re.search(r"\s{50,}", args) or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", args):
        out.append(_finding("lnk_hidden_args", CRITICAL, "Atalho com comando escondido",
                            f"Argumentos com {len(args)} caracteres, preenchidos com espaços ou caracteres invisíveis.",
                            "Técnica ZDI-CAN-25373 / CVE-2025-9491: a janela de propriedades não mostra o comando real.",
                            "Não abra. Apague o atalho."))
    if re.search(r"(powershell|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|curl|bitsadmin|certutil)", low):
        out.append(_finding("lnk_runs_interpreter", HIGH, "Atalho executa comandos",
                            "O atalho chama PowerShell, cmd ou outro interpretador.",
                            "É assim que atalhos maliciosos baixam e rodam malware.", "Não abra."))
    return out


def _lnk_arguments(data):
    """Extrai COMMAND_LINE_ARGUMENTS (MS-SHLLINK). None se não houver ou se o arquivo estiver truncado."""
    flags = struct.unpack_from("<I", data, 20)[0]
    has_idlist, has_info, has_name, has_rel, has_wd, has_args = (flags & b for b in (1, 2, 4, 8, 16, 32))
    unicode = flags & 0x80
    off = 76
    try:
        if has_idlist:
            off += 2 + struct.unpack_from("<H", data, off)[0]
        if has_info:
            off += struct.unpack_from("<I", data, off)[0]
        for present in (has_name, has_rel, has_wd):
            if present:
                n = struct.unpack_from("<H", data, off)[0]
                off += 2 + n * (2 if unicode else 1)
        if not has_args:
            return None
        n = struct.unpack_from("<H", data, off)[0]
        raw = data[off + 2: off + 2 + n * (2 if unicode else 1)]
        if len(raw) < n * (2 if unicode else 1):
            return None
        return raw.decode("utf-16-le" if unicode else "latin-1", errors="replace")
    except struct.error:
        return None


# ---------------------------------------------------------------- PE (.exe/.dll)

def inspect_pe(path):
    try:
        with open(path, "rb") as f:
            head = f.read(PE_HEADER_BYTES)
            size = f.seek(0, 2)
    except OSError:
        return []
    info = parse_pe(head)
    if info is None:
        if Path(path).suffix.lower() in {".exe", ".dll", ".scr"}:
            return [_finding("pe_invalid", HIGH, "Programa com formato inválido",
                             "A extensão diz programa, mas o conteúdo não é um executável do Windows.",
                             "Pode ser um arquivo disfarçado.", "Não execute.")]
        return []
    out = []
    secs = info["sections"]
    ep = info["entry_rva"]
    ep_sec = next((s for s in secs if s["va"] <= ep < s["va"] + max(s["vsize"], s["rsize"])), None)
    if secs and ep and ep_sec is None:
        out.append(_finding("pe_entry_outside", HIGH, "Ponto de entrada fora das seções",
                            "O programa começa a rodar num lugar que não pertence a nenhuma seção.",
                            "Sinal de executável adulterado ou infectado.", "Não execute."))
    elif ep_sec is not None and len(secs) > 1 and ep_sec is secs[-1] and not ep_sec["exec_named"]:
        out.append(_finding("pe_entry_last_section", HIGH, "Programa começa na última seção",
                            f"A execução começa na seção '{ep_sec['name']}', a última do arquivo.",
                            "Vírus que infectam .exe acrescentam uma seção no fim e desviam o início para ela.",
                            "Não execute. Compare o hash com a fonte original."))
    wx = [s["name"] for s in secs if s["chars"] & 0x20000000 and s["chars"] & 0x80000000]
    if wx:
        out.append(_finding("pe_wx_section", ATTENTION, "Seção gravável e executável",
                            f"Seção(ões) {', '.join(wx[:3])} podem ser escritas e executadas.",
                            "Comum em programas compactados/protegidos e em malware que se descompacta na memória.",
                            "Sozinho não prova nada; desconfie se houver outros sinais."))
    end = max((s["rptr"] + s["rsize"] for s in secs), default=0)
    if end and size - end > max(1024 * 1024, end):
        out.append(_finding("pe_overlay", INFO, "Dados anexados ao programa",
                            f"{(size - end) // 1024 // 1024} MB depois do fim do executável.",
                            "Instaladores legítimos fazem isso; droppers também.",
                            "Informativo; o Defender continua sendo a verificação principal."))
    return out


def parse_pe(head):
    try:
        if head[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe:pe + 4] != b"PE\0\0":
            return None
        nsec, opt_size = struct.unpack_from("<H", head, pe + 6)[0], struct.unpack_from("<H", head, pe + 20)[0]
        opt = pe + 24
        entry = struct.unpack_from("<I", head, opt + 16)[0]
        sections = []
        base = opt + opt_size
        for i in range(min(nsec, 96)):
            o = base + 40 * i
            raw_name = head[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", head, o + 8)
            chars = struct.unpack_from("<I", head, o + 36)[0]
            sections.append({"name": raw_name, "vsize": vsize, "va": va, "rsize": rsize, "rptr": rptr,
                             "chars": chars, "exec_named": raw_name.lower() in {".text", "code", ".code"}})
        return {"entry_rva": entry, "sections": sections}
    except (struct.error, IndexError):
        return None


# ---------------------------------------------------------------- scripts

def inspect_script(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_TEXT_BYTES)
    except OSError:
        return []
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
    low = text.lower()
    out = []
    for fid, level, rx, title, why in SCRIPT_RULES:
        m = re.search(rx, low)
        if m:
            out.append(_finding("script_" + fid, level, title,
                                f"Trecho encontrado: {m.group(0)[:80]!r}", why,
                                "Não execute. Se já executou, rode 'nitroguard health' e 'nitroguard diff'."))
    return out


# ---------------------------------------------------------------- entrada única

def inspect(path):
    """Achados (dicts) para um arquivo. Nunca executa nem extrai nada."""
    p = Path(path)
    suffix = p.suffix.lower()
    out = list(_name_tricks(p.name))
    try:
        if suffix == ".zip" or (suffix in {".jar"} and zipfile.is_zipfile(p)):
            out += inspect_zip(p)
        elif suffix == ".rar":
            out += inspect_rar(p)
        elif suffix == ".lnk":
            out += inspect_lnk(p)
        elif suffix in EXEC_EXT:
            out += inspect_pe(p)
        elif suffix in SCRIPT_EXT:
            out += inspect_script(p)
        elif suffix in DISK_IMAGE_EXT:
            out.append(_finding("disk_image", HIGH, "Imagem de disco baixada",
                                f"{p.name} é uma imagem (.iso/.img/.vhd).",
                                "Ao montar, os arquivos de dentro podem perder a marca de 'baixado da internet'.",
                                "Não monte sem verificar; prefira fontes oficiais."))
    except Exception as exc:  # um anticorpo com defeito nunca derruba o vigia
        out.append(_finding("antibody_error", INFO, "Inspeção incompleta",
                            f"Erro ao inspecionar ({type(exc).__name__}).", "Falha interna do NitroGameGuard.",
                            "O resultado do Defender continua valendo."))
    seen, unique = set(), []
    for f in out:
        if f["id"] not in seen:
            seen.add(f["id"])
            unique.append(f)
    return unique


def to_alerts(findings, name):
    return [Alert(f["level"], "ab_" + f["id"], f["title"], f["what"], f["why"], f["action"], name)
            for f in findings]
