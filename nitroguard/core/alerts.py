"""Alert levels, wording and a local store that records before notifying.

Levels follow the GUARD-005 notification proposal. Every alert says what
happened, why it matters and what to do. Nothing here deletes, blocks or
changes system settings.
"""
import json
import os
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

CRITICAL, HIGH, ATTENTION, INFO, UNAVAILABLE = "critical", "high", "attention", "info", "unavailable"
# Unavailable protection is treated as seriously as a critical alert.
RANK = {INFO: 0, ATTENTION: 1, HIGH: 2, CRITICAL: 3, UNAVAILABLE: 3}
LABEL = {CRITICAL: "CRITICO", HIGH: "ALTO", ATTENTION: "ATENCAO", INFO: "INFO",
         UNAVAILABLE: "SEM PROTECAO"}
DEDUP_SECONDS = 600


@dataclass
class Alert:
    level: str
    code: str
    title: str
    what: str
    why: str
    action: str
    subject: str = ""  # file name or item; never a full personal path in titles
    created: float = field(default_factory=time.time)

    def line(self):
        return f"[{LABEL[self.level]}] {self.title}: {self.action}"


def worst(levels):
    levels = list(levels)
    return max(levels, key=lambda lv: RANK[lv]) if levels else INFO


def default_db():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "NitroGameGuard" / "alerts.db"


class AlertStore:
    """Persist alerts before any notification so a crash cannot lose them."""

    def __init__(self, path=None):
        self.path = Path(path) if path else default_db()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY, created REAL, level TEXT, code TEXT, subject TEXT,
            payload TEXT, status TEXT DEFAULT 'new', repeats INTEGER DEFAULT 0)""")
        self.db.commit()

    def record(self, alert):
        """Store an alert. Returns (id, is_new). Repeats within 10 min are merged."""
        row = self.db.execute(
            "SELECT id FROM alerts WHERE code=? AND subject=? AND created>=? AND status!='resolved' "
            "ORDER BY id DESC LIMIT 1", (alert.code, alert.subject, alert.created - DEDUP_SECONDS)).fetchone()
        if row:
            self.db.execute("UPDATE alerts SET repeats=repeats+1 WHERE id=?", (row[0],))
            self.db.commit()
            return row[0], False
        cur = self.db.execute(
            "INSERT INTO alerts (created, level, code, subject, payload) VALUES (?,?,?,?,?)",
            (alert.created, alert.level, alert.code, alert.subject,
             json.dumps(asdict(alert), ensure_ascii=False)))
        self.db.commit()
        return cur.lastrowid, True

    def pending(self, minimum=HIGH):
        rows = self.db.execute("SELECT id, level, payload, repeats FROM alerts WHERE status='new'").fetchall()
        return [(i, json.loads(p), r) for i, lv, p, r in rows if RANK[lv] >= RANK[minimum]]

    def mark(self, alert_id, status):
        if status not in {"seen", "resolved", "false_positive"}:
            raise ValueError("invalid status")
        self.db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        self.db.commit()

    def close(self):
        self.db.close()
