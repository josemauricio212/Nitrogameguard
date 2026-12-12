"""Regressões do teste na VM Windows (VM-TEST-01), com recursos reais do Defender."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nitroguard.core.alerts import CRITICAL
from nitroguard.engine.scan import blocked_report, resource_matches
from nitroguard.shields.downloads import analyze_download

# Strings copiadas do Get-MpThreatDetection da VM (Windows Server 2025, Defender 4.18.26100.4)
REAL = [
    r"containerfile:_C:\Users\RUNNER~1\AppData\Local\Temp\ngg-downloads\jogo-teste.zip",
    r"file:_C:\Users\RUNNER~1\AppData\Local\Temp\ngg-downloads\jogo-teste.zip->(Zip)",
    r"file:_C:\Users\RUNNER~1\AppData\Local\Temp\ngg-downloads\jogo-teste.zip->setup/eicar.com",
    r"file:_C:\Users\runneradmin\Documents\ngg-ctl\eicar-solto.com",
]


def fake_ps(resources):
    out = json.dumps({"Recent": [{"ThreatID": 2147519003, "Resources": resources}]})
    return lambda *a, **k: {"status": "ok", "output": out}


class RealResourceFormatTests(unittest.TestCase):
    def test_all_real_forms_match_their_file(self):
        zip_path = r"C:\Users\RUNNER~1\AppData\Local\Temp\ngg-downloads\jogo-teste.zip"
        for r in REAL[:3]:
            self.assertTrue(resource_matches(r, zip_path), r)
        self.assertTrue(resource_matches(REAL[3], r"C:\Users\runneradmin\Documents\ngg-ctl\eicar-solto.com"))

    def test_real_forms_do_not_match_other_files(self):
        self.assertFalse(any(resource_matches(r, r"C:\Users\RUNNER~1\AppData\Local\Temp\ngg-downloads\jogo.zip") for r in REAL))


class BlockedByDefenderTests(unittest.TestCase):
    def test_unreadable_file_named_by_defender_is_threat(self):
        with tempfile.TemporaryDirectory() as d:
            gone = Path(d) / "jogo.zip"  # Defender removed it before we could read it
            r = blocked_report(gone, fake_ps([f"containerfile:_{os.path.abspath(gone)}"]))
            self.assertEqual(r["verdict"], "threat_detected")
            self.assertEqual(r["defender"], "blocked_by_defender")

    def test_unreadable_file_not_named_is_not_threat(self):
        self.assertIsNone(blocked_report("C:/x/outro.zip", fake_ps([r"file:_C:\y\eicar.com"])))

    def test_defender_query_failure_is_not_threat(self):
        self.assertIsNone(blocked_report("C:/x/a.zip", lambda *a, **k: {"status": "unavailable"}))

    def test_download_removed_by_realtime_becomes_critical_alert(self):
        with tempfile.TemporaryDirectory() as d:
            gone = Path(d) / "setup.exe"
            ps_fn = fake_ps([f"file:_{os.path.abspath(gone)}"])
            with patch("nitroguard.engine.scan.ps", ps_fn):
                rep = analyze_download(gone, use_defender=True, ps_fn=ps_fn)
            self.assertEqual(rep["verdict"], "threat_detected")
            self.assertTrue(any(a.level == CRITICAL for a in rep["alerts"]))

    def test_missing_file_without_detection_stays_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            ps_fn = fake_ps([])
            with patch("nitroguard.engine.scan.ps", ps_fn):
                rep = analyze_download(Path(d) / "a.zip", use_defender=True, ps_fn=ps_fn)
            self.assertEqual(rep["verdict"], "inconclusive")


class ThreatNotReanalyzedTests(unittest.TestCase):
    def test_threat_file_changed_by_defender_is_analyzed_once(self):
        from nitroguard.shields.downloads import DownloadWatcher
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "jogo.zip"
            calls = []

            def analyzer(p):
                calls.append(p)
                os.utime(p, ns=(1, 1))  # the Defender touched/blocked the file during analysis
                return {"verdict": "threat_detected", "alerts": []}

            w = DownloadWatcher(d, analyzer=analyzer)
            w.poll()                      # baseline: empty folder
            f.write_bytes(b"x" * 10)      # download finished after the watcher started
            results = [r for _ in range(8) for r in w.poll()]
            os.utime(f, ns=(2, 2))        # still being touched later on
            results += [r for _ in range(8) for r in w.poll()]
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(results), 1)

    def test_threat_forgotten_after_file_is_gone(self):
        from nitroguard.shields.downloads import DownloadWatcher
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "jogo.zip"
            calls = []
            w = DownloadWatcher(d, analyzer=lambda p: calls.append(p) or {"verdict": "threat_detected", "alerts": []})
            w.poll()
            f.write_bytes(b"x")
            [w.poll() for _ in range(4)]
            f.unlink()
            w.poll()
            f.write_bytes(b"novo download")   # same name downloaded again later
            [w.poll() for _ in range(4)]
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
