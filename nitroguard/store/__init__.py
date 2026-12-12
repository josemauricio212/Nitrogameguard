"""Reuse the existing SQLite format; do not create a competing database."""
from nitroguard.core.alerts import AlertStore, default_db, RANK

class HistoryStore(AlertStore):
    def history(self, limit=100):
        import json
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        rows = self.db.execute(
            "SELECT id,payload,status,repeats FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id": i, "alert": json.loads(p), "status": s, "repeats": r}
                for i, p, s, r in rows]
