"""Read-only verification of an original candidate against an independent digest."""
import hashlib
import os
import re
import stat
from nitroguard.engine.scan import checked_file

MAX_BYTES = 512 * 1024 * 1024
BLOCK = 1024 * 1024
DIGEST = re.compile(r"[0-9a-fA-F]{64}")

def verify_candidate(path, expected_sha256):
    if not isinstance(expected_sha256,str) or not DIGEST.fullmatch(expected_sha256):
        raise ValueError("An independently trusted SHA-256 is required")
    out = {"status":"inconclusive","hash_matches":False,"modified":False,
           "execution_authorized":False,
           "note":"A matching hash verifies bytes only; obtain the reference independently from the publisher."}
    try:
        p = checked_file(path)
        with p.open("rb") as f:
            a = os.fstat(f.fileno())
            if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or a.st_size > MAX_BYTES:
                return out
            h = hashlib.sha256()
            total = 0
            while True:
                data = f.read(BLOCK)
                if not data:
                    break
                total += len(data)
                if total > MAX_BYTES:
                    return out
                h.update(data)
            b = os.fstat(f.fileno())
            if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns) != (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) or total != a.st_size:
                return out
        out["hash_matches"] = h.hexdigest() == expected_sha256.lower()
        out["status"] = "reference_hash_matches" if out["hash_matches"] else "reference_hash_mismatch"
    except (OSError,ValueError):
        pass
    return out
