"""Bounded metadata-only observation of explicitly selected document folders."""
import os
import stat
from pathlib import Path
from nitroguard.core.alerts import Alert, ATTENTION, UNAVAILABLE

EXTENSIONS = {".txt", ".pdf", ".docx", ".xlsx", ".pptx", ".csv", ".jpg", ".png", ".odt", ".ods"}
LIMIT = 2048

def snapshot(folder, limit=LIMIT):
    if type(limit) is not int or not 1 <= limit <= LIMIT:
        raise ValueError("invalid limit")
    root = Path(os.path.abspath(folder))
    entries = {}
    try:
        for p in (root, *root.parents):
            st = p.lstat()
            if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 1024:
                raise ValueError("unsupported directory")
        count = 0
        with os.scandir(root) as it:
            for e in it:
                count += 1
                if count > limit:
                    return None
                s = e.stat(follow_symlinks=False)
                if stat.S_ISREG(s.st_mode) and not getattr(s, "st_file_attributes", 0) & 1024:
                    if Path(e.name).suffix.lower() in EXTENSIONS:
                        entries[e.name] = (s.st_size, s.st_mtime_ns)
    except (OSError, ValueError):
        return None
    return entries

def compare(before, after, threshold=12):
    if type(threshold) is not int or threshold < 2:
        raise ValueError("invalid threshold")
    if before is None or after is None:
        return [Alert(UNAVAILABLE, "document_observation_unavailable",
            "Monitor de documentos indisponível", "Pasta inacessível ou limite atingido.",
            "A cobertura deste monitor está incompleta.", "Confira a pasta selecionada e o Defender.")]
    removed = len(before.keys() - after.keys())
    modified = sum(before[k] != after[k] for k in before.keys() & after.keys())
    if removed + modified < threshold:
        return []
    return [Alert(ATTENTION, "document_mass_change", "Alteração em massa de documentos",
        f"{modified} modificados e {removed} ausentes na janela observada.",
        "Pode ser uma operação legítima ou um incidente de ransomware. O processo responsável é desconhecido.",
        "Se a alteração for inesperada, desconecte a rede, preserve evidências e consulte Segurança do Windows.")]
