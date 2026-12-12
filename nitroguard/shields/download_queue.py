"""Bounded, durable download pipeline; no execution or file modification.

One discovery loop, one static inspection worker, one native scan worker.
SQLite state is local to a single watcher process and trusted directory.
"""
import json
import os
import queue
import sqlite3
import threading
import time
import uuid
import hashlib
from dataclasses import asdict
from pathlib import Path
from nitroguard.core.alerts import Alert, ATTENTION
from nitroguard.engine.scan import checked_file
from nitroguard.shields import antibodies
from nitroguard.shields.downloads import (
    analyze_download, coverage_alert, scan_tree, watch_root, is_partial, MAX_ENTRIES,
)

MAX_OUTBOX = 2000

def incomplete(name, code="download_pipeline_incomplete"):
    return Alert(ATTENTION,code,"Análise incompleta",
                 f"Não foi possível concluir uma etapa de {name}.",
                 "O arquivo não foi liberado pela verificação.",
                 "Não execute até revisar o arquivo e o estado do Defender.",name)

def static_review(path):
    p=checked_file(path)
    findings=antibodies.inspect(p)
    return {"file":p.name,"verdict":"static_only",
            "alerts":antibodies.to_alerts(findings,p.name)}

def alert_key(a):
    return a.code.removeprefix("ab_")+"|"+a.level

class QueuedWatcher:
    def __init__(self, folder, db_path, *, analyzer=analyze_download,
                 quick=static_review, scan_existing=False, limit=MAX_ENTRIES):
        self.folder=watch_root(folder)
        self.limit=max(1,min(int(limit),MAX_ENTRIES))
        db_path=Path(db_path).absolute()
        if db_path.resolve().is_relative_to(self.folder.resolve()):
            raise ValueError("Queue database must be outside the watched folder")
        self.db=sqlite3.connect(db_path)
        self.db.row_factory=sqlite3.Row
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS queue_root(root TEXT PRIMARY KEY);
          CREATE TABLE IF NOT EXISTS jobs(
            rel TEXT PRIMARY KEY, id TEXT UNIQUE, size INTEGER, mtime INTEGER,
            phase TEXT, quick_codes TEXT DEFAULT '[]');
          CREATE TABLE IF NOT EXISTS native_seen(key TEXT PRIMARY KEY, observed REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS outbox(
            seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT);
        """)
        root=os.path.normcase(str(self.folder))
        prev=self.db.execute("SELECT root FROM queue_root").fetchone()
        if prev and prev["root"]!=root:
            self.db.close()
            raise ValueError("Queue database belongs to another folder")
        initial,partial=scan_tree(self.folder,self.limit)
        if not prev:
            self.db.execute("INSERT INTO queue_root VALUES(?)",(root,))
            if not scan_existing and not partial:
                initial_names=set(initial)
                for rel,sig in initial.items():
                    if not is_partial(rel,initial_names):
                        self._put(rel,sig,"done")
        self.db.commit()
        self.analyzers={"fast":quick,"deep":analyzer}
        self.running={}
        self.results=queue.SimpleQueue()
        self.stability={}
        self.coverage_incomplete=partial
        self.current=initial
        self._closed=False

    def _put(self, rel, sig, phase):
        self.db.execute("INSERT OR REPLACE INTO jobs(rel,id,size,mtime,phase,quick_codes) VALUES(?,?,?,?,?,'[]')",
                        (rel,uuid.uuid4().hex,*sig,phase))

    def _path(self, rel):
        p=Path(rel)
        if p.is_absolute() or p.drive or not p.parts or ".." in p.parts or ":" in rel:
            raise ValueError("Invalid queued relative path")
        return self.folder / p

    def _submit(self, row, phase):
        job=dict(row)
        path=self._path(job["rel"])
        fn=self.analyzers[phase]
        self.running[phase]=job["id"]
        def work():
            try:
                result=fn(path)
                if not isinstance(result,dict) or not isinstance(result.get("alerts",[]),list):
                    raise ValueError("Invalid analysis result")
                if not all(isinstance(a,Alert) for a in result.get("alerts",[])):
                    raise ValueError("Invalid alert type")
            except Exception:
                result={"file":path.name,"verdict":"inconclusive",
                        "alerts":[incomplete(path.name)],"analysis_failed":True}
            self.results.put((job,phase,result))
        threading.Thread(target=work,daemon=True,name="nitro-"+phase).start()

    def _finish(self, job, phase, result):
        self.running.pop(phase,None)
        rel=job["rel"]
        name=Path(rel).name
        row=self.db.execute("SELECT * FROM jobs WHERE id=?",(job["id"],)).fetchone()
        observed=self.current.get(rel)
        stale=(row is None or observed!=(job["size"],job["mtime"]) or is_partial(rel,self.current))
        alerts=result.get("alerts",[])
        codes=set(json.loads(job["quick_codes"]))
        verdict=result.get("verdict","inconclusive")
        if stale:
            # Keep positive detections as historical evidence, never clear a newer file.
            alerts=[a for a in alerts if a.code!="download_checked"]
            if verdict!="threat_detected":
                alerts.append(incomplete(name,"download_observation_changed"))
                verdict="inconclusive"
        if phase=="deep":
            # A critical static rule can also be emitted by the deep inspector.
            # Preserve a distinct native detection; drop exact duplicate heuristic codes.
            alerts=[a for a in alerts if alert_key(a) not in codes or a.code=="download_threat"]
        # Repeated native DetectionID is historical evidence, not clearance.
        # Never suppress without a stable native ID.
        repeated_native=False
        if phase=="deep" and verdict=="threat_detected":
            keys=set()
            for value in result.get("detection_ids",[]) or []:
                try:
                    ident=uuid.UUID(value)
                    if ident.int:
                        keys.add(hashlib.sha256((os.path.normcase(rel)+"|"+str(ident)).encode("utf-8")).hexdigest())
                except (ValueError,TypeError,AttributeError):
                    continue
            now=time.time()
            self.db.execute("DELETE FROM native_seen WHERE observed<?",(now-86400,))
            if keys:
                repeated_native=all(self.db.execute("SELECT 1 FROM native_seen WHERE key=?",(k,)).fetchone() for k in keys)
                for key in keys:
                    self.db.execute("INSERT OR REPLACE INTO native_seen VALUES(?,?)",(key,now))
                self.db.execute("DELETE FROM native_seen WHERE key IN (SELECT key FROM native_seen ORDER BY observed DESC LIMIT -1 OFFSET 10000)")
            if repeated_native:
                alerts=[a for a in alerts if a.code!="download_threat"]
        unique={}
        for a in alerts:
            unique[(a.code,a.subject)]=a
        alerts=list(unique.values())
        report={"file":name,"job_id":job["id"],"stage":phase,"verdict":verdict,
                "native_detection_repeated":repeated_native,"observation_changed":stale,"analysis_failed":bool(result.get("analysis_failed")),
                "alerts":[asdict(a) for a in alerts]}
        self.db.execute("INSERT INTO outbox(payload) VALUES(?)",(json.dumps(report,ensure_ascii=True),))
        if row:
            if phase=="fast":
                self.db.execute("UPDATE jobs SET phase='deep',quick_codes=? WHERE id=?",
                                (json.dumps([alert_key(a) for a in alerts]),job["id"]))
            else:
                self.db.execute("UPDATE jobs SET phase='done' WHERE id=?",(job["id"],))
        self.db.commit()

    def poll(self):
        current,partial=scan_tree(self.folder,self.limit)
        self.current=current
        self.coverage_incomplete=partial
        names=set(current)
        if len(self.stability)>self.limit*2:
            self.stability.clear()
            self.coverage_incomplete=True
        # Do not infer deletion from an incomplete snapshot.
        if not partial:
            self.stability={k:v for k,v in self.stability.items() if k in names}
            for row in self.db.execute("SELECT rel,id FROM jobs WHERE phase='done'").fetchall():
                if row["rel"] not in names and row["id"] not in self.running.values():
                    self.db.execute("DELETE FROM jobs WHERE id=?",(row["id"],))
        count=self.db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        rows={r["rel"]:r for r in self.db.execute("SELECT * FROM jobs")}
        for rel,sig in current.items():
            if is_partial(rel,names):
                self.stability.pop(rel,None)
                continue
            previous=self.stability.get(rel)
            self.stability[rel]=(sig,previous[1]+1 if previous and previous[0]==sig else 1)
            old=rows.get(rel)
            if self.stability[rel][1]<2 or (old and (old["size"],old["mtime"])==sig):
                continue
            if old and old["id"] in self.running.values():
                continue
            if old is None and count>=self.limit:
                self.coverage_incomplete=True
                continue
            self._put(rel,sig,"fast")
            count+=old is None
        self.db.commit()
        while True:
            try:
                job,phase,result=self.results.get_nowait()
            except queue.Empty:
                break
            self._finish(job,phase,result)
        if self.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]>=MAX_OUTBOX:
            self.coverage_incomplete=True
            return
        for phase in ("fast","deep"):
            if phase in self.running:
                continue
            for row in self.db.execute("SELECT * FROM jobs WHERE phase=? ORDER BY rowid",(phase,)):
                rel=row["rel"]
                # Skip changing files, not the rest of the queue.
                if rel in current and (is_partial(rel,names) or current[rel]!=(row["size"],row["mtime"])):
                    continue
                self._submit(row,phase)
                break

    def pending_reports(self):
        for row in self.db.execute("SELECT seq,payload FROM outbox ORDER BY seq").fetchall():
            r=json.loads(row["payload"])
            r["alerts"]=[Alert(**a) for a in r["alerts"]]
            yield row["seq"],r

    def ack(self, seq):
        self.db.execute("DELETE FROM outbox WHERE seq=?",(seq,))
        self.db.commit()

    @property
    def pending(self):
        return self.db.execute("SELECT COUNT(*) FROM jobs WHERE phase!='done'").fetchone()[0]

    def close(self):
        # Running native scans cannot be interrupted safely here. Their jobs remain
        # pending and are retried after restart. Never wait on them in discovery.
        if not self._closed:
            self._closed=True
            self.db.close()

def watch_queued(folder, db_path, interval=5, cycles=None, on_cycle=None, **kw):
    w=QueuedWatcher(folder,db_path,**kw)
    try:
        n=0
        warned=False
        while cycles is None or n<cycles:
            if on_cycle:
                on_cycle()
            w.poll()
            for seq,r in w.pending_reports():
                yield r
                w.ack(seq)
            if w.coverage_incomplete and not warned:
                yield {"file":"(monitor)","verdict":"inconclusive","stage":"coverage",
                       "alerts":[coverage_alert()]}
            warned=w.coverage_incomplete
            n+=1
            if cycles is None or n<cycles:
                time.sleep(interval)
        if w.pending:
            yield {"file":"(monitor)","stage":"pending","verdict":"inconclusive",
                   "pending":w.pending,"alerts":[incomplete("fila","download_queue_pending")]}
    finally:
        w.close()
