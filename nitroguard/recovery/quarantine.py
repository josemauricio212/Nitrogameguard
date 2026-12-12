"""Manual staging only; actual malware quarantine belongs to Defender."""
import json
import os
import uuid
from pathlib import Path
from nitroguard.engine.scan import checked_file, fingerprint

def hold(path, confirm=False):
    if os.name != "nt" or not confirm:
        raise ValueError("Windows and explicit --confirm required")
    source = checked_file(path)
    downloads = Path.home() / "Downloads"
    if not source.is_relative_to(downloads) or source == downloads:
        raise ValueError("Manual staging limited to the default Downloads directory")
    root = Path(os.environ["LOCALAPPDATA"]) / "NitroGameGuard" / "hold"
    root.mkdir(parents=True, exist_ok=True)
    for q in (root, *root.parents):
        if q.is_symlink() or getattr(q.lstat(), "st_file_attributes", 0) & 1024:
            raise ValueError("Unsafe staging path")
    report = fingerprint(source)
    if source.stat().st_dev != root.stat().st_dev:
        raise ValueError("Cross-volume staging refused")
    item = root / uuid.uuid4().hex
    item.mkdir()
    metadata = item / "metadata.json"
    metadata.write_text(json.dumps({"original": str(source), **report}, indent=2), encoding="utf-8")
    # Never overwrite, never execute; on failure retain metadata for diagnosis.
    source.rename(item / "payload.hold")
    return {"status": "staged", "id": item.name, "note": "Not a sandbox or secure quarantine. Use Defender for malware."}
