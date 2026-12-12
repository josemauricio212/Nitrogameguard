"""Tests for Security Health, Download Shield, Install Diff and alerts.

Synthetic data only: no malware, no real Defender calls, no credentials.
"""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, UNAVAILABLE, Alert, AlertStore, worst
from nitroguard.shields.downloads import DownloadWatcher, analyze_download, is_partial
from nitroguard.engine.scan import interpret_scan
from nitroguard.windows.health import defender_usable, evaluate
from nitroguard.shields.install import diff, list_binaries, list_startup

GOOD = {"AMRunningMode": "Normal", "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
        "IsTamperProtected": True, "AntivirusSignatureAge": 1, "ControlledFolderAccess": 1,
        "Firewall": [{"Name": "Domain", "Enabled": "True"}, {"Name": "Private", "Enabled": "True"}],
        "SmartAppControl": 1}


def codes(alerts):
    return {a.code for a in alerts}


class HealthTests(unittest.TestCase):
    def test_all_good_has_no_alerts(self):
        self.assertEqual(evaluate(GOOD), [])
        self.assertTrue(defender_usable(GOOD))

    def test_unknown_status_is_unavailable(self):
        alerts = evaluate(None)
        self.assertEqual(alerts[0].level, UNAVAILABLE)
        self.assertFalse(defender_usable(None))

    def test_passive_mode_is_not_usable(self):
        s = {**GOOD, "AMRunningMode": "Passive Mode"}
        self.assertIn("defender_not_active", codes(evaluate(s)))
        self.assertFalse(defender_usable(s))

    def test_realtime_and_tamper(self):
        s = {**GOOD, "RealTimeProtectionEnabled": False, "IsTamperProtected": False}
        found = {a.code: a.level for a in evaluate(s)}
        self.assertEqual(found["realtime_off"], CRITICAL)
        self.assertEqual(found["tamper_off"], HIGH)

    def test_signature_age_thresholds(self):
        self.assertIn("signatures_aging", codes(evaluate({**GOOD, "AntivirusSignatureAge": 5})))
        self.assertIn("signatures_old", codes(evaluate({**GOOD, "AntivirusSignatureAge": 30})))
        self.assertFalse(defender_usable({**GOOD, "AntivirusSignatureAge": 30}))

    def test_firewall_off(self):
        s = {**GOOD, "Firewall": [{"Name": "Public", "Enabled": "False"}]}
        self.assertIn("firewall_off", codes(evaluate(s)))

    def test_informational_items(self):
        s = {**GOOD, "ControlledFolderAccess": 0, "SmartAppControl": 0}
        self.assertEqual({a.level for a in evaluate(s)}, {INFO})


class ScanVerdictTests(unittest.TestCase):
    def ok(self, **kw):
        return {"status": "ok", "output": json.dumps({**GOOD, "Detections": 0, **kw})}

    def test_never_safe(self):
        verdicts = {interpret_scan(r)[1] for r in (self.ok(), self.ok(Detections=2), {"status": "unavailable"},
                                                    self.ok(RealTimeProtectionEnabled=False))}
        self.assertNotIn("safe", verdicts)

    def test_detection(self):
        self.assertEqual(interpret_scan(self.ok(Detections=1))[1], "threat_detected")

    def test_no_detection_only_when_usable(self):
        # K1: usable Defender + zero correlated detections is reported as an explicitly
        # unconfirmed "no detection" (INFO), not as a warning on every download.
        self.assertEqual(interpret_scan(self.ok())[1], "no_detection_unconfirmed")
        self.assertEqual(interpret_scan(self.ok(AMRunningMode="Passive Mode"))[1], "inconclusive")
        self.assertEqual(interpret_scan({"status": "unavailable"}), ("unavailable", "inconclusive",
                         "Defender indisponível ou sem permissão para verificar."))

    def test_missing_detection_data_stays_inconclusive(self):
        data = dict(GOOD)
        self.assertEqual(interpret_scan({"status": "ok", "output": json.dumps(data)})[1], "inconclusive")

    def test_garbage_output(self):
        self.assertEqual(interpret_scan({"status": "ok", "output": "not json"})[1], "inconclusive")


class DownloadTests(unittest.TestCase):
    def test_partial_names(self):
        names = {"game.iso", "game.iso.aria2", "setup.exe.crdownload", "ok.zip"}
        self.assertTrue(is_partial("game.iso", names))
        self.assertTrue(is_partial("setup.exe.crdownload", names))
        self.assertFalse(is_partial("ok.zip", names))

    def test_waits_until_stable_and_runs_once(self):
        seen = []
        with tempfile.TemporaryDirectory() as d:
            w = DownloadWatcher(d, analyzer=lambda p: seen.append(p.name) or {"file": p.name, "alerts": []})
            (Path(d) / "setup.exe").write_bytes(b"a")
            self.assertEqual(w.poll(), [])          # first sighting
            (Path(d) / "setup.exe").write_bytes(b"ab")
            self.assertEqual(w.poll(), [])          # changed: restart count
            self.assertEqual(len(w.poll()), 1)      # stable for two polls
            self.assertEqual(w.poll(), [])          # not analyzed twice
            self.assertEqual(seen, ["setup.exe"])

    def test_existing_files_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "old.exe").write_bytes(b"old")
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []})
            self.assertEqual(w.poll() + w.poll(), [])
            w2 = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []}, scan_existing=True)
            self.assertEqual(len(w2.poll() + w2.poll()), 1)

    def test_partial_download_ignored_until_done(self):
        with tempfile.TemporaryDirectory() as d:
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []})
            (Path(d) / "repack.bin").write_bytes(b"x")
            (Path(d) / "repack.bin.aria2").write_bytes(b"ctl")
            self.assertEqual(w.poll() + w.poll() + w.poll(), [])
            os.remove(Path(d) / "repack.bin.aria2")
            self.assertEqual(w.poll(), [])
            self.assertEqual(len(w.poll()), 1)

    def test_subfolders_are_watched(self):
        with tempfile.TemporaryDirectory() as d:
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []})
            sub = Path(d) / "Game Repack"
            sub.mkdir()
            (sub / "setup.exe").write_bytes(b"x")
            (sub / "data.bin").write_bytes(b"x")
            (sub / "data.bin.aria2").write_bytes(b"ctl")
            got = [r["file"] for r in w.poll() + w.poll() + w.poll() + w.poll()]
            self.assertEqual(got, ["setup.exe"])  # data.bin still downloading

    def test_one_analysis_per_poll_oldest_first(self):
        with tempfile.TemporaryDirectory() as d:
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []})
            (Path(d) / "a.exe").write_bytes(b"1")
            w.poll()
            (Path(d) / "b.exe").write_bytes(b"1")
            batches = [w.poll() for _ in range(4)]
            self.assertTrue(all(len(b) <= 1 for b in batches))
            self.assertEqual([r["file"] for b in batches for r in b], ["a.exe", "b.exe"])

    def test_changed_after_inspection_is_reanalyzed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "setup.exe"

            def analyzer(path):
                path.write_bytes(b"grew while scanning")  # simulate change during analysis
                return {"file": path.name, "verdict": "no_detection", "alerts": []}
            w = DownloadWatcher(d, analyzer=analyzer)
            p.write_bytes(b"x")
            w.poll()
            r = w.poll()[0]
            self.assertEqual(r["status"], "changed_after_inspection")
            self.assertEqual(r["verdict"], "inconclusive")
            self.assertEqual(w.pending, 0)  # state reset; will be seen as new on next poll
            self.assertEqual(w.poll(), [])

    def test_entry_limit_marks_coverage_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.exe", "b.exe", "c.exe"):
                (Path(d) / name).write_bytes(b"x")
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []}, limit=2)
            w.poll()
            self.assertTrue(w.coverage_incomplete)
            from nitroguard.shields.downloads import watch
            first = next(watch(d, interval=2, cycles=1, limit=2,
                               analyzer=lambda p: {"file": p.name, "alerts": []}))
            self.assertEqual(first["alerts"][0].code, "monitor_coverage_incomplete")

    def test_rejects_drive_root_and_home(self):
        with self.assertRaises(ValueError):
            DownloadWatcher(Path.home())
        with self.assertRaises(ValueError):
            DownloadWatcher(Path(Path.home().anchor))

    def test_signature_ignores_scandir_inode_fields(self):
        # Regression for PR #6 on Windows: scandir stats there have st_nlink == 0.
        from nitroguard.shields.downloads import scan_tree
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "x.exe").write_bytes(b"abc")
            files, incomplete = scan_tree(d)
            self.assertFalse(incomplete)
            size, mtime = files["x.exe"]
            self.assertEqual(size, 3)

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlinks_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "real.txt"
            target.write_text("x")
            (Path(d) / "link.exe").symlink_to(target)
            w = DownloadWatcher(d, analyzer=lambda p: {"file": p.name, "alerts": []}, scan_existing=True)
            names = [r["file"] for r in w.poll() + w.poll()]
            self.assertEqual(names, ["real.txt"])

    def test_alerts_from_scan(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "invoice.pdf.exe"
            p.write_bytes(b"harmless")
            fake_scan = lambda path: {"sha256": "x", "flags": ["executable_or_script", "double_extension"],
                                      "defender": "scan_completed", "verdict": "threat_detected", "note": ""}
            sig = lambda *a, **k: {"status": "ok", "output": "NotSigned"}
            r = analyze_download(p, ps_fn=sig, scan_fn=fake_scan)
            found = {a.code: a.level for a in r["alerts"]}
            self.assertEqual(found["download_threat"], CRITICAL)
            self.assertEqual(found["double_extension"], HIGH)
            self.assertEqual(found["unsigned"], ATTENTION)
            self.assertNotIn("download_inconclusive", found)

    def test_unavailable_defender_is_inconclusive_not_clean(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "setup.exe"
            p.write_bytes(b"harmless")
            with patch("nitroguard.engine.scan.ps", return_value={"status": "unavailable"}):
                r = analyze_download(p, ps_fn=lambda *a, **k: {"status": "unavailable"})
            self.assertEqual(r["verdict"], "inconclusive")
            self.assertIn("download_inconclusive", codes(r["alerts"]))

    def test_harmless_text_file_not_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "readme.txt"
            p.write_text("hello")
            called = []
            r = analyze_download(p, scan_fn=lambda x: called.append(x))
            self.assertEqual(called, [])
            self.assertEqual(r["alerts"], [])


BEFORE = {"defender": {"AMRunningMode": "Normal", "RealTimeProtectionEnabled": True, "IsTamperProtected": True},
          "exclusions": {"paths": [], "processes": [], "extensions": []},
          "tasks": {"\\Microsoft\\Windows\\Defrag": "defrag.exe"},
          "run": {"HKCU\\Run\\Discord": "discord.exe"}, "services": {"WinDefend": "MsMpEng.exe"},
          "startup": [], "binaries": {}}


class InstallDiffTests(unittest.TestCase):
    def test_no_change_no_alerts(self):
        self.assertEqual(diff(BEFORE, json.loads(json.dumps(BEFORE))), [])

    def test_exclusion_added_is_critical_and_first(self):
        after = json.loads(json.dumps(BEFORE))
        after["exclusions"]["paths"] = ["C:\\Users\\Demo\\AppData\\Roaming\\x"]
        after["run"]["HKCU\\Run\\Updater"] = "C:\\Users\\Demo\\AppData\\Roaming\\x\\u.exe"
        alerts = diff(BEFORE, after)
        self.assertEqual(alerts[0].code, "defender_exclusion_added")
        self.assertEqual(alerts[0].level, CRITICAL)
        self.assertIn("new_autorun", codes(alerts))

    def test_protection_turned_off(self):
        after = json.loads(json.dumps(BEFORE))
        after["defender"].update(RealTimeProtectionEnabled=False, IsTamperProtected=False)
        self.assertTrue({"realtime_turned_off", "tamper_turned_off"} <= codes(diff(BEFORE, after)))

    def test_persistence(self):
        after = json.loads(json.dumps(BEFORE))
        after["tasks"]["\\Evil"] = "x.exe"
        after["tasks"]["\\Microsoft\\Windows\\Defrag"] = "other.exe"
        after["services"]["EasyAntiCheat"] = "eac.exe"
        after["startup"] = ["C:\\Startup\\x.lnk"]
        self.assertTrue({"new_task", "task_changed", "new_service", "new_startup_file"} <= codes(diff(BEFORE, after)))

    def test_unreadable_exclusions_reported_not_guessed(self):
        b = {**BEFORE, "exclusions": None}
        alerts = diff(b, b)
        self.assertEqual([a.code for a in alerts], ["exclusions_unreadable"])
        self.assertEqual(alerts[0].level, INFO)

    def test_binaries_temp_vs_appdata_and_aggregation(self):
        after = json.loads(json.dumps(BEFORE))
        with patch.dict(os.environ, {"TEMP": "C:\\Temp"}):
            after["binaries"] = {"C:\\Temp\\a.dll": [1, 1], "C:\\AppData\\Roaming\\x\\b.dll": [1, 1]}
            found = {a.code: a.level for a in diff(BEFORE, after)}
            self.assertEqual(found["new_binary_temp"], ATTENTION)
            self.assertEqual(found["new_binary_appdata"], HIGH)
            after["binaries"] = {f"C:\\AppData\\{i}.dll": [1, 1] for i in range(40)}
            self.assertEqual(sum(a.code == "new_binary_appdata" for a in diff(BEFORE, after)), 1)

    def test_collectors_on_temp_tree(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a" / "b" / "c").mkdir(parents=True)
            (root / "a" / "x.exe").write_bytes(b"1")
            (root / "a" / "b" / "y.dll").write_bytes(b"1")
            (root / "a" / "b" / "c" / "deep.exe").write_bytes(b"1")
            (root / "a" / "notes.txt").write_text("1")
            found = {Path(p).name for p in list_binaries([(root, 2)])}
            self.assertEqual(found, {"x.exe", "y.dll"})
            (root / "start").mkdir()
            (root / "start" / "app.lnk").write_bytes(b"1")
            self.assertEqual([Path(p).name for p in list_startup([root / "start"])], ["app.lnk"])


class AlertStoreTests(unittest.TestCase):
    def test_record_before_notify_dedupe_and_persist(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "alerts.db"
            s = AlertStore(db)
            a = Alert(CRITICAL, "download_threat", "t", "w", "y", "do", "setup.exe")
            first, new = s.record(a)
            again, new2 = s.record(Alert(CRITICAL, "download_threat", "t", "w", "y", "do", "setup.exe"))
            self.assertTrue(new)
            self.assertFalse(new2)
            self.assertEqual(first, again)
            s.close()
            s2 = AlertStore(db)  # survives a restart
            pending = s2.pending()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0][2], 1)
            s2.mark(first, "seen")
            self.assertEqual(s2.pending(), [])
            with self.assertRaises(ValueError):
                s2.mark(first, "deleted")
            s2.close()

    def test_old_alert_not_merged(self):
        with tempfile.TemporaryDirectory() as d:
            s = AlertStore(Path(d) / "a.db")
            old = Alert(HIGH, "new_task", "t", "w", "y", "do", "x", created=time.time() - 3600)
            s.record(old)
            _, new = s.record(Alert(HIGH, "new_task", "t", "w", "y", "do", "x"))
            self.assertTrue(new)
            s.close()

    def test_worst(self):
        self.assertEqual(worst([INFO, HIGH, ATTENTION]), HIGH)
        self.assertEqual(worst([]), INFO)


if __name__ == "__main__":
    unittest.main()
