import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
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
    def test_path_stat_identity_can_differ_from_handle(self):
        # Reproduce Windows metadata discrepancy without needing Windows.
        with tempfile.TemporaryDirectory() as d:
            p,q=Path(d)/"a.txt",Path(d)/"b.txt"
            p.write_bytes(b"synthetic backup fixture")
            real_stat=Path.stat
            def different_path_stat(path, *args, **kwargs):
                result=real_stat(path,*args,**kwargs)
                if path==p:
                    altered=SimpleNamespace(**{name: getattr(result, name) for name in dir(result)
                                              if name.startswith("st_")})
                    altered.st_dev=result.st_dev+1
                    altered.st_ino=result.st_ino+1
                    return altered
                return result
            with patch.object(Path,"stat",different_path_stat):
                result=copy_verified(p,q,confirm=True)
            self.assertEqual(result["status"],"copy_verified")
            self.assertEqual(q.read_bytes(),p.read_bytes())

    def test_same_handle_change_still_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p,q=Path(d)/"a.txt",Path(d)/"b.txt"
            p.write_bytes(b"synthetic backup fixture")
            original=os.fstat
            calls=0
            def changed_stat(fd):
                nonlocal calls
                result=original(fd)
                calls+=1
                if calls>=3:
                    altered=SimpleNamespace(**{name: getattr(result, name) for name in dir(result)
                                              if name.startswith("st_")})
                    altered.st_mtime_ns=result.st_mtime_ns+1
                    return altered
                return result
            with patch("nitroguard.recovery.backup.os.fstat",side_effect=changed_stat):
                with self.assertRaisesRegex(ValueError,"changed"):
                    copy_verified(p,q,confirm=True)
            self.assertFalse(q.exists())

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
