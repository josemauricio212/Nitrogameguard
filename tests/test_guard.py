import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from nitroguard.engine.scan import fingerprint, scan
from nitroguard.shields.lab import simulate
from nitroguard.shields.accounts import account_signal
from nitroguard.shields.network import load_indicators, network_signal
from nitroguard.shields.monitor import watch
from nitroguard.recovery.quarantine import hold

class GuardTests(unittest.TestCase):
    def test_lab(self):
        self.assertEqual([x["record"] for x in simulate()["alerts"]], [1, 2, 3])
    def test_hash_and_double_extension(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "demo.pdf.exe"
            p.write_bytes(b"harmless")
            r = fingerprint(p)
            self.assertEqual(r["sha256"], hashlib.sha256(b"harmless").hexdigest())
            self.assertIn("double_extension", r["flags"])
            self.assertEqual(r["verdict"], "inconclusive")
    def test_scan_unavailable(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "demo.txt"
            p.write_text("harmless")
            with patch("nitroguard.engine.scan.ps", return_value={"status": "unavailable"}):
                self.assertEqual(scan(p)["defender"], "unavailable")
    def test_no_memory_read(self):
        self.assertIsNone(account_signal({"id":10,"data":{"TargetImage":"lsass.exe","GrantedAccess":"0x1000"}}))
    def test_network_default_empty(self):
        self.assertIsNone(network_signal({"id":3,"data":{"DestinationIp":"192.0.2.10"}}, load_indicators()))
    def test_missing_provider(self):
        with patch("nitroguard.shields.monitor.read_events", return_value={"status":"unavailable"}):
            self.assertEqual(next(watch(set()))["status"], "unavailable")
    def test_hold_requires_consent(self):
        with self.assertRaises(ValueError):
            hold("dummy", False)

if __name__ == "__main__":
    unittest.main()
