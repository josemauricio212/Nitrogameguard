"""Tests for notifications and the GUI controller. No display, no real toasts."""
import queue
import tempfile
import time
import unittest
from pathlib import Path

from nitroguard.core.alerts import ATTENTION, CRITICAL, HIGH, INFO, UNAVAILABLE, Alert, AlertStore
from nitroguard.ui.gui import GuardController, summary_level
from nitroguard.notify.notifier import QUNS_ACCEPTS, QUNS_D3D_FULLSCREEN, QUNS_QUIET, Notifier, toast_xml


def alert(level, code="x", subject="setup.exe"):
    return Alert(level, code, f"t-{code}", "w", "y", "faça isso", subject)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class NotifierTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.state = QUNS_ACCEPTS
        self.clock = Clock()
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AlertStore(Path(self.tmp.name) / "a.db")
        self.n = Notifier(self.store, sender=lambda t, b, lv: self.sent.append((t, b, lv)) or True,
                          state_fn=lambda: self.state, clock=self.clock)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def record(self, a):
        return self.store.record(a)

    def test_info_history_only(self):
        i, new = self.record(alert(INFO))
        self.assertEqual(self.n.notify(i, alert(INFO), new), "history_only")
        self.assertEqual(self.sent, [])

    def test_merged_repeat_not_notified(self):
        self.assertEqual(self.n.notify(1, alert(CRITICAL), is_new=False), "merged")
        self.assertEqual(self.sent, [])

    def test_attention_rate_limit_and_summary(self):
        for k in range(8):
            a = alert(ATTENTION, code=f"a{k}")
            i, new = self.record(a)
            self.n.notify(i, a, new)
        self.assertEqual(len(self.sent), 5)
        self.assertEqual(len(self.n.deferred), 3)
        actions = self.n.tick()
        self.assertIn(("summary", 3), actions)

    def test_game_mode_defers_high_but_shows_critical(self):
        self.state = QUNS_D3D_FULLSCREEN
        h, c = alert(HIGH, "h"), alert(CRITICAL, "c")
        hi, _ = self.record(h)
        ci, _ = self.record(c)
        self.assertEqual(self.n.notify(hi, h), "deferred")
        self.assertEqual(self.n.notify(ci, c), "shown_and_deferred")
        self.assertEqual([s[2] for s in self.sent], [CRITICAL])
        self.assertEqual(self.n.tick(), [])  # still in game
        self.state = QUNS_ACCEPTS
        actions = self.n.tick()
        self.assertIn(("shown_after_busy", hi), actions)
        self.assertIn(("shown_after_busy", ci), actions)

    def test_quiet_time_defers_non_critical(self):
        self.state = QUNS_QUIET
        a = alert(ATTENTION)
        i, _ = self.record(a)
        self.assertEqual(self.n.notify(i, a), "deferred")
        u = alert(UNAVAILABLE, "u")
        ui, _ = self.record(u)
        self.assertEqual(self.n.notify(ui, u), "shown")

    def test_critical_escalates_until_seen(self):
        a = alert(CRITICAL)
        i, _ = self.record(a)
        self.n.notify(i, a)
        self.clock.t += 60
        self.assertEqual(self.n.tick(), [])
        self.clock.t += 5 * 60
        self.assertEqual(self.n.tick(), [("repeated", i)])
        self.clock.t += 10 * 60
        self.assertEqual(self.n.tick(), [])  # next repeat only after 30 min
        self.clock.t += 30 * 60
        self.assertEqual(self.n.tick(), [("repeated", i)])
        self.store.mark(i, "seen")
        self.clock.t += 60 * 60
        self.assertEqual(self.n.tick(), [])

    def test_high_repeats_once(self):
        a = alert(HIGH)
        i, _ = self.record(a)
        self.n.notify(i, a)
        self.clock.t += 16 * 60
        self.assertEqual(self.n.tick(), [("repeated", i)])
        self.clock.t += 120 * 60
        self.assertEqual(self.n.tick(), [])

    def test_toast_privacy_and_escaping(self):
        a = Alert(CRITICAL, "x", "Título <script>", "C:\\Users\\Demo\\secret\\path.exe", "y", "Faça & confira", "path.exe")
        i, _ = self.record(a)
        self.n.notify(i, a)
        title, body, _ = self.sent[0]
        self.assertNotIn("Users", body)  # 'what' (may hold paths) is never in the toast
        xml = toast_xml(title, body, CRITICAL)
        self.assertIn("&lt;script&gt;", xml)
        self.assertIn("&amp;", xml)
        self.assertNotIn("<script>", xml)


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "a.db"
        self.snaps = {}

    def tearDown(self):
        self.tmp.cleanup()

    def ctl(self, **kw):
        defaults = dict(db=self.db, notify=False,
                        snapshot_fn=lambda: {"n": len(self.snaps)},
                        save_fn=lambda s, name: self.snaps.__setitem__(name, s) or name,
                        load_fn=lambda name: self.snaps[name])
        defaults.update(kw)
        return GuardController(**defaults)

    def wait(self, c, kind, timeout=5):
        end = time.time() + timeout
        while time.time() < end:
            try:
                k, data = c.events.get(timeout=0.1)
            except queue.Empty:
                continue
            if k == kind:
                return data
            if k == "error":
                self.fail(data)
        self.fail(f"no {kind} event")

    def test_health_records_alerts(self):
        report = {"alerts": [alert(CRITICAL, "realtime_off", "")], "overall": CRITICAL, "defender_usable": False}
        c = self.ctl(health_fn=lambda: report)
        c.run_health()
        self.assertIs(self.wait(c, "health"), report)
        rows = c.pending_alerts()
        self.assertEqual(rows[0][1]["code"], "realtime_off")
        self.assertEqual(summary_level(rows), CRITICAL)

    def test_snapshot_and_diff_flow(self):
        c = self.ctl(diff_fn=lambda b, a: [alert(HIGH, "new_task", "Evil")])
        c.snapshot_before()
        self.wait(c, "snapshot_before")
        c.snapshot_after_and_diff()
        alerts = self.wait(c, "diff")
        self.assertEqual(alerts[0].code, "new_task")
        self.assertEqual(set(self.snaps), {"before", "after"})

    def test_mark_alert(self):
        c = self.ctl(health_fn=lambda: {"alerts": [alert(HIGH, "tamper_off", "")]})
        c.run_health()
        self.wait(c, "health")
        i = c.pending_alerts()[0][0]
        c.mark(i, "seen")
        self.assertEqual(c.pending_alerts(), [])

    def test_watch_start_stop_and_events(self):
        with tempfile.TemporaryDirectory() as d:
            c = self.ctl(analyzer=lambda p, **kw: {"file": p.name, "verdict": "inconclusive",
                                                   "alerts": [alert(ATTENTION, "download_inconclusive", p.name)]})
            c.start_watch(d, use_defender=False, interval=0.05)
            self.assertTrue(c.watching)
            (Path(d) / "setup.exe").write_bytes(b"harmless")
            r = self.wait(c, "download")
            self.assertEqual(r["file"], "setup.exe")
            c.stop_watch()
            self.assertEqual(self.wait(c, "watch"), "stopped")
            c._watch_thread.join(2)  # the event is sent just before the thread closes its store
            self.assertFalse(c.watching)
            self.assertEqual(c.pending_alerts()[0][1]["code"], "download_inconclusive")

    def test_watch_rejects_bad_folder(self):
        c = self.ctl()
        with self.assertRaises(ValueError):
            c.start_watch(str(Path.home()))

    def test_errors_reach_the_window(self):
        def boom():
            raise RuntimeError("provider exploded")
        c = self.ctl(health_fn=boom)
        c.run_health()
        end = time.time() + 5
        while time.time() < end:
            k, data = c.events.get(timeout=1)
            if k == "error":
                self.assertIn("provider exploded", data)
                return
        self.fail("error not reported")

    def test_emergency_steps_available(self):
        self.assertGreaterEqual(len(self.ctl().emergency_steps()), 3)


if __name__ == "__main__":
    unittest.main()
