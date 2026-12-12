import json
import tempfile
import unittest
from pathlib import Path
from nitroguard.shields.prevention import execution, personal, emergency
from nitroguard.shields.integrity import baseline, compare

def provider(d):
    return lambda s: {"status":"ok","output":json.dumps(d)}

class PreventionTests(unittest.TestCase):
    def test_events(self):
        r=execution(lambda:{"AppControl":2},provider({"audit":1,"blocked":2,"truncated":False}))
        self.assertEqual(r["mode"],"enforced")
        self.assertFalse(r["enforcement_by_guard"])
        self.assertEqual(r["events_last_hour"]["blocked"],2)
    def test_unavailable(self):
        r=execution(lambda:None,provider({"audit":True,"blocked":0,"truncated":False}))
        self.assertEqual(r["mode"],"unknown")
        self.assertIsNone(r["events_last_hour"])
    def test_personal(self):
        self.assertFalse(personal(provider({"elevated_admin":False}))["isolation_verified"])
    def test_emergency(self):
        self.assertEqual(emergency()["status"],"guidance_only")
    def test_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"test.txt"
            p.write_bytes(b"harmless")
            m=baseline([str(p)])
            self.assertEqual(compare(m)["files"][0]["status"],"unchanged")
            p.write_bytes(b"changed")
            self.assertEqual(compare(m)["files"][0]["status"],"changed")
            p.unlink()
            self.assertEqual(compare(m)["files"][0]["status"],"missing")
    def test_bad_manifest(self):
        with self.assertRaises(ValueError):
            compare({"schema":1,"files":[{"path":"relative","sha256":"x"}]})
