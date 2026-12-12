import json
import unittest
from unittest.mock import Mock, patch
from nitroguard.windows import remediation as r
from nitroguard.windows.identity import posture
from nitroguard.shields.accounts import account_signal
from nitroguard.shields.monitor import analyze, watch
from nitroguard.response import identity_review

P=r"C:\Lab\fixture.exe"
def ok(d):
    return {"status":"ok","output":json.dumps(d)}
def record(status=2,success=True,additional=0):
    return {"Resources":["file:_"+P],"Status":status,"Success":success,"ErrorCode":0,"Additional":additional}
def history(*rows):
    return ok({"Truncated":False,"Recent":list(rows)})
def event(src=r"C:\Lab\fixture.exe",dst=r"C:\Program Files\Steam\steam.exe",access="0x0010"):
    return {"id":10,"record":1,"data":{"SourceImage":src,"TargetImage":dst,"GrantedAccess":access}}

class ResponseTests(unittest.TestCase):
    def test_native_history(self):
        for code,expected in ((2,"cleaned"),(3,"quarantined"),(4,"removed")):
            self.assertEqual(r.history_status(history(record(code)),P),"defender_reported_"+expected)
    def test_no_clearance(self):
        for rec in (record(1),record(6),record(4,False),record(2,True,8)):
            self.assertEqual(r.history_status(history(rec),P),"detected_review_required")
    def test_history_unrelated_and_truncated(self):
        self.assertEqual(r.history_status(history(record()),P+"2"),"no_recent_matching_record")
        self.assertEqual(r.history_status(ok({"Truncated":True,"Recent":[]}),P),"history_unavailable_or_incomplete")
    def test_explicit_scan(self):
        scan=Mock()
        with self.assertRaises(ValueError):
            r.executable_review(P,scan_fn=scan)
        scan.assert_not_called()
    def test_review_does_not_call_global_removal(self):
        scan=Mock(return_value={"verdict":"threat_detected"})
        ps=Mock(return_value=history(record(4)))
        result=r.executable_review("fixture.exe",True,scan,ps)
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["rewritten_by_guard"])
        self.assertEqual(ps.call_args.args[0],r.HISTORY_PS)
    def test_global_confirmation_required(self):
        ps=Mock()
        with self.assertRaises(ValueError):
            r.remove_active(1,"yes",ps)
        ps.assert_not_called()
    def test_global_count_changed(self):
        ps=Mock(return_value=ok({"Active":2}))
        self.assertEqual(r.remove_active(1,r.CONFIRM_ALL,ps)["status"],"not_requested")
        self.assertEqual(ps.call_count,1)
    def test_global_native_request_mock(self):
        ps=Mock(side_effect=[ok({"Active":1}),ok({"Requested":True}),ok({"Active":0})])
        result=r.remove_active(1,r.CONFIRM_ALL,ps)
        self.assertEqual(result["status"],"removal_requested")
        self.assertEqual(result["active_after"],0)
        self.assertFalse(result["execution_authorized"])
    def test_browser_client_signal(self):
        self.assertEqual(account_signal(event()),"browser_process_access_review")
        self.assertEqual(account_signal(event(dst=r"C:\Program Files\Browser\chrome.exe")),"browser_process_access_review")
        self.assertEqual(analyze([event()],set())[0]["severity"],"attention")
    def test_same_image_and_low_access(self):
        self.assertIsNone(account_signal(event(src=r"C:\Program Files\Steam\steam.exe")))
        self.assertIsNone(account_signal(event(access="0x1000")))
        self.assertIsNone(account_signal(event(access="garbage")))
    def test_posture_no_guarantee(self):
        result=posture(lambda *a,**kw:ok({"Services":[1,2],"AppControl":2}))
        self.assertEqual(result["credential_guard"],"running")
        self.assertEqual(result["browser_session_protection"],"not_verified")
        self.assertFalse(result["settings_changed"])
    def test_identity_provider_unavailable(self):
        result=identity_review(lambda **kw:{"status":"unavailable"},lambda:{"credential_guard":"unknown"})
        self.assertEqual(result["event_coverage"],"incomplete")
        self.assertFalse(result["account_theft_prevented"])
    def test_identity_telemetry_no_paths(self):
        result=identity_review(lambda **kw:{"status":"ok","events":[event()],"possibly_truncated":False},lambda:{})
        self.assertEqual(result["account_signals"],["browser_process_access_review"])
        self.assertNotIn("fixture.exe",json.dumps(result))
    def test_game_mode_does_not_reduce_sampling(self):
        with patch("nitroguard.shields.monitor.read_events",return_value={"status":"ok","events":[],"possibly_truncated":False}) as fn:
            list(watch(set(),False))
            before=fn.call_args
            list(watch(set(),True))
            self.assertEqual(before,fn.call_args)
