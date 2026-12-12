import unittest
from unittest.mock import patch
from nitroguard.readiness import account_review, incident_plan, gaming_policy, gaming_probe, validate_windows

class ReadinessTests(unittest.TestCase):
    def test_account_unknown_is_not_verified(self):
        r = account_review("steam", {"mfa_or_passkey":"yes"})
        self.assertFalse(r["verified"])
        self.assertEqual(len(r["missing_or_unknown"]), 3)
    def test_account_rejects_secret_field(self):
        with self.assertRaises(ValueError):
            account_review("steam", {"password":"dummy"})
    def test_incident_no_automatic_actions(self):
        for kind in ("account", "ransomware", "unknown"):
            self.assertFalse(incident_plan(kind)["automatic_actions"])
    def test_game_never_changes_native_security(self):
        for active in (True, False):
            r = gaming_policy(active)
            self.assertFalse(r["native_protection_changes"])
            self.assertEqual(r["event_interval_seconds"], 15)
        self.assertTrue(gaming_policy(True)["defer_optional_backup"])
    def test_probe_unavailable(self):
        self.assertEqual(gaming_probe(1, read_fn=lambda **kw: {"status":"unavailable"})["status"], "unavailable")
    def test_probe_deduplicates(self):
        calls = []
        def read(**kw):
            calls.append(kw)
            return {"status":"ok", "events":[{"id":1,"record":1,"data":{"Image":r"C:\Downloads\demo.exe"}}]}
        r = gaming_probe(2, read_fn=read, sleep_fn=lambda _:None)
        self.assertEqual(r["event_count"], 1)
        self.assertEqual(r["signal_count"], 1)
        self.assertEqual(calls, [{"seconds":45,"limit":300}]*2)
    def test_probe_bounds(self):
        for n in (0, 13, True):
            with self.assertRaises(ValueError):
                gaming_probe(n)
    def test_diagnostic_not_certification(self):
        with patch("nitroguard.readiness.os.name", "nt"):
            r = validate_windows(lambda:None, lambda:{"account_type":"unknown"},
                                 lambda **kw:{"status":"unavailable"})
        self.assertFalse(r["validated"])
        self.assertFalse(r["defender_usable"])
        self.assertFalse(r["sysmon_readable"])
