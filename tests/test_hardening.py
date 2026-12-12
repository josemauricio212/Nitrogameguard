import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from nitroguard.engine.scan import detection_ids
from nitroguard.core.alerts import Alert, CRITICAL
from nitroguard.shields.download_queue import QueuedWatcher
from nitroguard.recovery.backup import copy_verified, bounded_read

ID1="02c59c0d-9ee7-4a03-8df8-1029af64ba40"
ID2="c7def85f-3a7e-4fd2-b45b-a6ec44ca2f5e"

class HardeningTests(unittest.TestCase):
    def test_native_id_correlation(self):
        path=r"C:\Test\a.zip"
        rows=[{"DetectionID":"{"+ID1.upper()+"}","Resources":["containerfile:_"+path]},
              {"DetectionID":ID2,"Resources":[r"C:\Test\b.zip"]},
              {"DetectionID":"bad","Resources":[path]}]
        result={"status":"ok","output":json.dumps({"Recent":rows})}
        self.assertEqual(detection_ids(result,path),[ID1])

    def test_native_repeat_and_distinct_event(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"downloads"
            root.mkdir()
            p=root/"a.zip"
            ids=[ID1]
            def fast(p):
                return {"verdict":"static_only","alerts":[]}
            def deep(p):
                return {"verdict":"threat_detected","detection_ids":list(ids),
                        "alerts":[Alert(CRITICAL,"download_threat","Fixture","Test","Test","Review",p.name)]}
            w=QueuedWatcher(root,Path(d)/"queue.db",quick=fast,analyzer=deep)
            def collect():
                end=time.monotonic()+5
                while time.monotonic()<end:
                    w.poll()
                    for seq,r in w.pending_reports():
                        w.ack(seq)
                        if r["stage"]=="deep":
                            return r
                    time.sleep(.01)
                self.fail("No deep report")
            try:
                p.write_bytes(b"first")
                a=collect()
                p.write_bytes(b"second metadata change")
                b=collect()
                ids[:]=[ID2]
                p.write_bytes(b"third distinct event fixture")
                c=collect()
                self.assertEqual([r["native_detection_repeated"] for r in (a,b,c)],[False,True,False])
                self.assertEqual([r["verdict"] for r in (a,b,c)],["threat_detected"]*3)
                self.assertEqual([len(r["alerts"]) for r in (a,b,c)],[1,0,1])
                ids.clear()
                p.write_bytes(b"no trustworthy native id")
                self.assertEqual(len(collect()["alerts"]),1)
            finally:
                w.close()

    def test_failed_copy_does_not_publish_partial(self):
        with tempfile.TemporaryDirectory() as d:
            p,q=Path(d)/"a.txt",Path(d)/"b.txt"
            p.write_bytes(b"harmless")
            def fail(source,output=None):
                if output is not None:
                    output.write(b"partial")
                    raise ValueError("synthetic failure")
                return bounded_read(source,output)
            with patch("nitroguard.recovery.backup.bounded_read",side_effect=fail):
                with self.assertRaises(ValueError):
                    copy_verified(p,q,confirm=True)
            self.assertFalse(q.exists())
            self.assertEqual(list(Path(d).glob("*.ngg-partial")),[])

    @unittest.skipIf(os.name=="nt","POSIX symlink fixture; Windows junction test separately")
    def test_source_link_swap_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p,q,x=Path(d)/"a.txt",Path(d)/"b.txt",Path(d)/"other.txt"
            p.write_bytes(b"expected")
            x.write_bytes(b"not expected")
            original=Path.open
            def swapped(path,*args,**kw):
                if path==p and not p.is_symlink():
                    p.unlink()
                    p.symlink_to(x)
                return original(path,*args,**kw)
            with patch.object(Path,"open",swapped):
                with self.assertRaises((ValueError,OSError)):
                    copy_verified(p,q,confirm=True)
            self.assertFalse(q.exists())
