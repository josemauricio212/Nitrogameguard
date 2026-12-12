"""Bounded, read-only download observation with opt-in Defender requests."""
import os
import stat
import time
from pathlib import Path
from .engine import checked_file, fingerprint, scan, EXECUTABLE

CANDIDATES = EXECUTABLE | {".zip", ".rar", ".7z", ".iso", ".msix", ".appx", ".com", ".hta", ".wsf", ".jar", ".cpl"}
LIMIT = 10000
MAX_BYTES = 2 * 1024**3

def link(p, st):
    return p.is_symlink() or bool(getattr(st, "st_file_attributes", 0) & 1024)

def root_path(value):
    p = Path(os.path.abspath(value))
    if p == Path(p.anchor) or p == Path.home():
        raise ValueError("Select a dedicated download folder")
    for q in (p, *p.parents):
        if link(q, q.lstat()):
            raise ValueError("Links and reparse points not supported")
    if not p.is_dir():
        raise ValueError("Folder must exist")
    return p

def sig(st):
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)

def snapshot(root, limit):
    root = root_path(root)
    stack, rows = [root], {}
    count, incomplete = 0, False
    while stack:
        directory = stack.pop()
        try:
            if link(directory, directory.lstat()):
                incomplete = True
                continue
            with os.scandir(directory) as entries:
                for e in entries:
                    count += 1
                    if count > limit:
                        return rows, True
                    p = Path(e.path)
                    try:
                        st = e.stat(follow_symlinks=False)
                        if link(p, st):
                            incomplete = True
                        elif stat.S_ISDIR(st.st_mode):
                            stack.append(p)
                        elif stat.S_ISREG(st.st_mode) and p.suffix.lower() in CANDIDATES:
                            if st.st_nlink == 1:
                                rows[p] = sig(st)
                            else:
                                incomplete = True
                    except OSError:
                        incomplete = True
        except OSError:
            incomplete = True
    return rows, incomplete

class Watcher:
    def __init__(self, root, auto_scan=False, settle=15, limit=LIMIT):
        self.root = root_path(root)
        self.auto_scan = auto_scan
        self.settle = max(1, settle)
        self.limit = max(1, min(limit, LIMIT))
        self.state = {}
        self.done = {}

    def tick(self, now=None):
        now = time.monotonic() if now is None else now
        rows, incomplete = snapshot(self.root, self.limit)
        # Reconcile every cycle. Entries missing in an incomplete snapshot are not assumed deleted.
        if not incomplete:
            self.state = {p:v for p,v in self.state.items() if p in rows}
            self.done = {p:v for p,v in self.done.items() if p in rows}
        if len(self.state) + len(rows) > self.limit * 2:
            self.state.clear()
            self.done.clear()
            incomplete = True
        events, ready = [], []
        for p, s in rows.items():
            old = self.state.get(p)
            if old is None or old[0] != s:
                self.state[p] = (s, now)
                self.done.pop(p, None)
                events.append({"file":str(p.relative_to(self.root)), "status":"observed_or_changed"})
            elif self.done.get(p) != s and now-old[1] >= self.settle:
                ready.append((old[1], str(p), p, s))
        # At most one expensive operation per cycle.
        if ready:
            _, _, p, s = min(ready)
            out = {"file":str(p.relative_to(self.root)), "verdict":"inconclusive"}
            try:
                p = checked_file(p)
                if not p.is_relative_to(self.root) or sig(p.stat()) != s:
                    raise ValueError("File changed")
                if s[0] > MAX_BYTES:
                    out.update(status="manual_review_required", reason="Automatic size limit")
                else:
                    out.update(scan(p) if self.auto_scan else fingerprint(p))
                    out["status"] = "inspected"
                    try:
                        changed = sig(p.stat()) != s
                    except OSError:
                        changed = True
                    if changed:
                        out.update(status="changed_or_removed_after_inspection", verdict="inconclusive")
                self.done[p] = s
            except (OSError, ValueError):
                out.update(status="inspection_failed", reason="File changed, inaccessible or unsupported")
                self.done[p] = s
            events.append(out)
        return {"status":"monitoring","coverage_incomplete":incomplete,
                "events_truncated":len(events)>100,"events":events[-100:],
                "pending":sum(self.done.get(p)!=s for p,s in rows.items()),
                "note":"Stable metadata is not proof of completion. Polling misses transient files. No execution blocking."}
