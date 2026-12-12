import tempfile
import unittest
from pathlib import Path
from nitroguard.recovery.backup import copy_verified
from nitroguard.shields.preflight import preflight

class RecoveryTests(unittest.TestCase):
    def test_backup_restore(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            src,bak,restored=[root/n for n in ("source.txt","backup.txt","restored.txt")]
            src.write_bytes(b"harmless document")
            result=copy_verified(src,bak,confirm=True)
            src.write_bytes(b"changed")
            copy_verified(bak,restored,result["sha256"],confirm=True)
            self.assertEqual(restored.read_bytes(),b"harmless document")
            self.assertEqual(src.read_bytes(),b"changed")
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p,q=Path(d)/"a.txt",Path(d)/"b.txt"
            p.write_text("a");q.write_text("b")
            with self.assertRaises(FileExistsError):
                copy_verified(p,q,confirm=True)
            self.assertEqual(q.read_text(),"b")
    def test_wrong_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p,q=Path(d)/"a.txt",Path(d)/"b.txt"
            p.write_text("a")
            with self.assertRaises(ValueError):
                copy_verified(p,q,"0"*64,confirm=True)
            self.assertFalse(q.exists())
    def test_requires_consent(self):
        with self.assertRaises(ValueError):
            copy_verified("x","y")
    def test_threat_preflight(self):
        r=preflight("setup.exe",lambda p:{"verdict":"threat_detected"},lambda:None)
        self.assertEqual(r["review"],"do_not_execute")
        self.assertIn("threat_detected",r["reasons"])
        self.assertFalse(r["execution_authorized"])
    def test_no_auto_approval(self):
        s={"AMRunningMode":"Normal","AntivirusEnabled":True,"RealTimeProtectionEnabled":True,
           "AntivirusSignatureAge":0,"AppControl":2}
        r=preflight("setup.exe",lambda p:{"verdict":"no_detection","signature":"Valid"},lambda:s)
        self.assertEqual(r["review"],"manual_review_required")
        self.assertFalse(r["execution_authorized"])
