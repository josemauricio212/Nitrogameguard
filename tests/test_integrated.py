import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from nitroguard.core.alerts import Alert
from nitroguard.shields import persistence, ransomware
from nitroguard.windows.persistence import inventory
from nitroguard.store import HistoryStore
from nitroguard.service.agent import run, event_alerts

def inv():
    return {k: {} for k in persistence.CATEGORIES}

class PersistenceTests(unittest.TestCase):
    def test_changed_not_malware_verdict(self):
        a, b = inv(), inv()
        b["run"]["a"*64] = "b"*64
        self.assertEqual([x.code for x in persistence.compare(a,b)], ["persistence_run"])
    def test_unknown_not_empty(self):
        b = inv()
        b["tasks"] = None
        self.assertEqual(persistence.compare(inv(), b)[0].level, "unavailable")
    def test_provider_failure(self):
        r = inventory(lambda *a, **kw: {"status":"unavailable"})
        self.assertTrue(all(v is None for v in r.values()))

class DocumentTests(unittest.TestCase):
    def test_mass_change_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(12):
                (Path(d)/f"{i}.txt").write_text("a")
            a = ransomware.snapshot(d)
            for i in range(12):
                (Path(d)/f"{i}.txt").write_text("longer")
            b = ransomware.snapshot(d)
            self.assertEqual(ransomware.compare(a,b)[0].code,"document_mass_change")
    def test_limit_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(2):
                (Path(d)/f"{i}.txt").write_text("a")
            self.assertIsNone(ransomware.snapshot(d,limit=1))
            self.assertEqual(ransomware.compare({},None)[0].level,"unavailable")

class AgentTests(unittest.TestCase):
    def test_record_before_notice(self):
        order = []
        store = Mock()
        store.record.side_effect = lambda a: (order.append("record") or 1,True)
        notifier = Mock()
        notifier.notify.side_effect = lambda *a: order.append("notify")
        results = list(run(store,notifier,cycles=1,
            events_fn=lambda **k: {"status":"unavailable"},
            inventory_fn=inv, health_fn=lambda:{"alerts":[]}))
        self.assertEqual(order,["record","notify"])
        self.assertEqual(results[0]["alerts"],1)
    def test_event_truncation(self):
        a = event_alerts({"status":"ok","events":[],"possibly_truncated":True},set(),set())
        self.assertEqual(a[0].level,"unavailable")
    def test_history_reuses_database(self):
        with tempfile.TemporaryDirectory() as d:
            s = HistoryStore(Path(d)/"test.db")
            try:
                i,_ = s.record(Alert("info","test","title","what","why","action"))
                self.assertEqual(s.history()[0]["id"],i)
            finally:
                s.close()
