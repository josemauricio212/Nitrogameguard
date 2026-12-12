import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from guard.downloads import Watcher
from guard.protection import execution, emergency

class DownloadTests(unittest.TestCase):
    def test_observe_settle_change(self):
        with tempfile.TemporaryDirectory() as d:
            w = Watcher(d, settle=2)
            p = Path(d)/"demo.exe"
            p.write_bytes(b"harmless")
            self.assertEqual(w.tick(0)["events"][0]["status"],"observed_or_changed")
            self.assertFalse(w.tick(1)["events"])
            report = w.tick(2)["events"][0]
            self.assertEqual(report["verdict"],"inconclusive")
            self.assertFalse(w.tick(3)["events"])
            p.write_bytes(b"harmless changed")
            self.assertEqual(w.tick(4)["events"][0]["status"],"observed_or_changed")
            self.assertEqual(w.tick(6)["events"][0]["status"],"inspected")
    def test_scan_opt_in(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"demo.exe").write_bytes(b"harmless")
            w = Watcher(d, auto_scan=True, settle=1)
            w.tick(0)
            with patch("guard.downloads.scan", return_value={"defender":"scan_requested","verdict":"inconclusive"}) as scanner:
                report=w.tick(1)["events"][0]
                scanner.assert_called_once()
                self.assertEqual(report["defender"],"scan_requested")
    def test_limit(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.exe","b.exe"):
                (Path(d)/name).write_bytes(b"x")
            self.assertTrue(Watcher(d,limit=1).tick(0)["coverage_incomplete"])
    def test_execution_unavailable(self):
        with patch("guard.protection.ps",return_value={"status":"unavailable"}):
            self.assertEqual(execution()["mode"],"unknown")
    def test_emergency_is_guidance(self):
        self.assertEqual(emergency()["status"],"guidance_only")
