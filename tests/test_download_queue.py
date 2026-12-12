import tempfile
import threading
import time
import unittest
from pathlib import Path
from nitroguard.core.alerts import Alert, HIGH, CRITICAL
from nitroguard.shields.download_queue import QueuedWatcher

def result(path, alerts=(), verdict="inconclusive"):
    return {"file":path.name,"verdict":verdict,"alerts":list(alerts)}

def alert(name, code="ab_double_extension",level=HIGH):
    return Alert(level,code,"Test fixture","Inert fixture","Synthetic test","Review",name)

class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)/"downloads"
        self.root.mkdir()
        self.db=Path(self.tmp.name)/"queue.db"
        self.watchers=[]
    def tearDown(self):
        for w in self.watchers:
            w.close()
        self.tmp.cleanup()
    def watcher(self,quick=result,deep=result,**kw):
        w=QueuedWatcher(self.root,self.db,quick=quick,analyzer=deep,**kw)
        self.watchers.append(w)
        return w
    def pump(self,w,until,timeout=5):
        reports=[]
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            w.poll()
            for seq,r in w.pending_reports():
                reports.append(r)
                w.ack(seq)
            if until(reports):
                return reports
            time.sleep(.01)
        self.fail("Pipeline did not produce expected synthetic reports")
    def test_slow_native_scan_does_not_block_static_or_discovery(self):
        entered=threading.Event()
        release=threading.Event()
        def deep(p):
            if p.name=="01.zip":
                entered.set()
                release.wait(6)
            return result(p)
        w=self.watcher(deep=deep)
        (self.root/"01.zip").write_bytes(b"harmless")
        try:
            first=self.pump(w,lambda _:entered.is_set())
            for n in range(2,9):
                (self.root/f"{n:02}.txt").write_bytes(b"inert fixture")
            reports=self.pump(w,lambda rs:sum(r["stage"]=="fast" for r in rs)>=7)
            self.assertEqual({r["file"] for r in reports if r["stage"]=="fast"},
                             {f"{n:02}.txt" for n in range(2,9)})
            self.assertTrue(entered.is_set())
            self.assertFalse(any(r["stage"]=="deep" for r in first+reports))
        finally:
            release.set()
        self.pump(w,lambda rs:sum(r["stage"]=="deep" for r in rs)==8)
    def test_failure_does_not_stop_other_files(self):
        def fail_one(p):
            if p.name=="a.txt":
                raise RuntimeError("synthetic error")
            return result(p)
        w=self.watcher(deep=fail_one)
        for n in ("a.txt","b.txt"):
            (self.root/n).write_text("test")
        rs=self.pump(w,lambda rs:sum(r["stage"]=="deep" for r in rs)==2)
        deep={r["file"]:r for r in rs if r["stage"]=="deep"}
        self.assertTrue(deep["a.txt"]["analysis_failed"])
        self.assertEqual(deep["a.txt"]["verdict"],"inconclusive")
        self.assertFalse(deep["b.txt"]["analysis_failed"])
    def test_partial_not_queued_until_complete(self):
        w=self.watcher()
        p=self.root/"game.zip"
        p.write_bytes(b"fixture")
        control=self.root/"game.zip.aria2"
        control.write_bytes(b"partial")
        for _ in range(4):
            w.poll()
        self.assertEqual(w.pending,0)
        control.unlink()
        self.pump(w,lambda rs:any(r["stage"]=="deep" for r in rs))
    def test_dedup_per_job_across_stages(self):
        def quick(p):
            return result(p,[alert(p.name)])
        def deep(p):
            return result(p,[alert(p.name,"double_extension"),alert(p.name,"download_threat",CRITICAL)],"threat_detected")
        w=self.watcher(quick,deep)
        (self.root/"fixture.exe").write_bytes(b"inert")
        rs=self.pump(w,lambda rs:any(r["stage"]=="deep" for r in rs))
        self.assertEqual(len({r["job_id"] for r in rs}),1)
        self.assertEqual([a.code for r in rs for a in r["alerts"]],["ab_double_extension","download_threat"])
    def test_new_version_at_same_path_not_suppressed(self):
        w=self.watcher(deep=lambda p:result(p,verdict="threat_detected"))
        p=self.root/"fixture.exe"
        p.write_bytes(b"one")
        a=self.pump(w,lambda rs:any(r["stage"]=="deep" for r in rs))
        p.write_bytes(b"new version")
        b=self.pump(w,lambda rs:any(r["stage"]=="deep" for r in rs))
        self.assertNotEqual(a[0]["job_id"],b[0]["job_id"])
    def test_persistent_outbox_replays_until_acknowledged(self):
        w=self.watcher()
        (self.root/"fixture.txt").write_text("fixture")
        end=time.monotonic()+5
        saved=[]
        while time.monotonic()<end and not saved:
            w.poll()
            saved=list(w.pending_reports())
            time.sleep(.01)
        self.assertTrue(saved)
        seq,report=saved[0]
        w.close()
        w2=self.watcher()
        replay=list(w2.pending_reports())
        self.assertEqual(replay[0][1]["job_id"],report["job_id"])
        w2.ack(seq)
        self.assertNotIn(seq,[n for n,_ in w2.pending_reports()])
    def test_database_root_bound(self):
        w=self.watcher()
        w.close()
        other=Path(self.tmp.name)/"other"
        other.mkdir()
        with self.assertRaises(ValueError):
            QueuedWatcher(other,self.db)
    def test_database_outside_downloads(self):
        with self.assertRaises(ValueError):
            QueuedWatcher(self.root,self.root/"queue.db")
