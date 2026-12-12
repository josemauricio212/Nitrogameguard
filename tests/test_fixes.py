"""Regression tests for GUARD-FIXES-01 (K1, K2, K4, P6). Synthetic data only."""
import json
import tempfile
import unittest
from pathlib import Path

from nitroguard.core.alerts import INFO
from nitroguard.shields.downloads import DownloadWatcher, download_alerts
from nitroguard.engine.scan import count_matches, interpret_scan, resource_matches
from nitroguard.shields.prevention import personal

GOOD = {"AMRunningMode": "Normal", "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
        "AntivirusSignatureAge": 1}
ZIP = r"C:\Users\Demo\Downloads\Game Repack\setup.zip"


class ArchiveCorrelationTests(unittest.TestCase):  # K2
    def test_resource_forms(self):
        for res in (ZIP, "file:_" + ZIP, "containerfile:_" + ZIP, "file:_" + ZIP + "->setup.exe",
                    "containerfile:_" + ZIP.upper() + "->data\\crack.dll", "file:_\\\\?\\" + ZIP):
            self.assertTrue(resource_matches(res, ZIP), res)

    def test_no_false_matches(self):
        for res in ("file:_" + ZIP + ".bak", "file:_C:\\Users\\Demo\\Downloads\\Game Repack\\setup.zip2",
                    "file:_C:\\Other\\setup.zip", "", None, 42):
            self.assertFalse(resource_matches(res, ZIP), res)

    def test_detection_inside_archive_is_threat(self):
        out = {**GOOD, "Recent": [{"ThreatID": 1, "Resources": ["containerfile:_" + ZIP, "file:_" + ZIP + "->x.exe"]},
                                  {"ThreatID": 2, "Resources": ["file:_C:\\Other\\a.exe"]}]}
        r = interpret_scan({"status": "ok", "output": json.dumps(out)}, ZIP)
        self.assertEqual(r[1], "threat_detected")

    def test_single_item_unwrapped_by_powershell(self):
        self.assertEqual(count_matches({"Recent": {"ThreatID": 1, "Resources": "file:_" + ZIP}}, ZIP), 1)

    def test_unrelated_detection_does_not_count(self):
        out = {**GOOD, "Recent": [{"ThreatID": 2, "Resources": ["file:_C:\\Other\\a.exe"]}]}
        self.assertEqual(interpret_scan({"status": "ok", "output": json.dumps(out)}, ZIP)[1], "no_detection_unconfirmed")

    def test_missing_recent_stays_inconclusive(self):
        self.assertEqual(interpret_scan({"status": "ok", "output": json.dumps(GOOD)}, ZIP)[1], "inconclusive")


class InconclusiveNoiseTests(unittest.TestCase):  # K1
    def test_unconfirmed_no_detection_is_info_only(self):
        alerts = download_alerts({"file": "SteamSetup.exe", "verdict": "no_detection_unconfirmed", "flags": []}, True)
        self.assertEqual([(a.level, a.code) for a in alerts], [(INFO, "download_checked")])
        self.assertIn("não é comprovada", alerts[0].why)


class RebaselineTests(unittest.TestCase):  # K4
    def test_overflow_rebaselines_instead_of_reanalyzing_everything(self):
        with tempfile.TemporaryDirectory() as d:
            seen = []
            for i in range(3):  # more files than the limit -> incomplete snapshot keeps old state
                (Path(d) / f"old{i}.exe").write_bytes(b"x")
            w = DownloadWatcher(d, analyzer=lambda p: seen.append(p.name) or {"file": p.name, "alerts": []}, limit=2)
            # Simulate state that grew past 2 x limit (e.g. many renamed/removed entries).
            w.state = {f"ghost{i}.exe": ((1, 1), 1, i) for i in range(10)}
            w.done = {}
            w.poll()
            self.assertTrue(w.coverage_incomplete)
            self.assertTrue(w.done)  # re-baselined with what was visible, not emptied
            self.assertTrue(set(w.done) <= {"old0.exe", "old1.exe", "old2.exe"})
            for _ in range(3):
                w.poll()
            self.assertEqual(seen, [])  # files already present were not re-analyzed


class AdminAccountTests(unittest.TestCase):  # P6
    def provider(self, d):
        return lambda s: {"status": "ok", "output": json.dumps(d)}

    def test_admin_with_uac_not_elevated(self):
        r = personal(self.provider({"elevated_admin": False, "admin_account": True}))
        self.assertEqual(r["account_type"], "administrator")
        self.assertIsNotNone(r["warning"])

    def test_standard_account(self):
        r = personal(self.provider({"elevated_admin": False, "admin_account": False}))
        self.assertEqual(r["account_type"], "standard")
        self.assertIsNone(r["warning"])

    def test_unknown(self):
        r = personal(lambda s: {"status": "unavailable"})
        self.assertEqual(r["account_type"], "unknown")
        self.assertFalse(r["isolation_verified"])


if __name__ == "__main__":
    unittest.main()
