"""Nitro GameGuard graphical interface (tkinter, standard library only).

The window never touches Windows settings. Long operations run in worker
threads; only the main thread touches widgets (results arrive through a
queue). Each thread opens its own AlertStore because SQLite connections
are per-thread.
"""
import queue
import threading
from nitroguard.core.alerts import CRITICAL, HIGH, INFO, LABEL, RANK, UNAVAILABLE, AlertStore

BG, PANEL, RED, WHITE, GRAY = "#0B0B0D", "#1A1A1E", "#FF0033", "#FFFFFF", "#9AA0A6"
LEVEL_COLOR = {"critical": RED, "unavailable": RED, "high": "#FF8A3D", "attention": "#FFCC4D", "info": GRAY}
FONT = "Segoe UI"


class GuardController:
    """All behavior behind the window, testable without a display."""

    def __init__(self, db=None, notify=True, events=None, health_fn=None, analyzer=None,
                 snapshot_fn=None, save_fn=None, load_fn=None, diff_fn=None, notifier_factory=None):
        from nitroguard.windows import health
        from nitroguard.shields import install as installdiff
        from nitroguard.shields.downloads import analyze_download
        self.db = db
        self.notify = notify
        self.events = events if events is not None else queue.Queue()
        self.health_fn = health_fn or health.report
        self.analyzer = analyzer or analyze_download
        self.snapshot_fn = snapshot_fn or installdiff.take_snapshot
        self.save_fn = save_fn or installdiff.save
        self.load_fn = load_fn or installdiff.load
        self.diff_fn = diff_fn or installdiff.diff
        self.notifier_factory = notifier_factory
        self._stop = threading.Event()
        self._watch_thread = None

    # ----- helpers
    def _notifier(self, store):
        if not self.notify:
            return None
        if self.notifier_factory is not None:
            return self.notifier_factory(store)
        import os
        if os.name != "nt":
            return None
        from nitroguard.notify.notifier import Notifier
        return Notifier(store)

    def _record(self, alerts, store, notifier):
        for a in alerts:
            alert_id, is_new = store.record(a)
            if notifier is not None:
                notifier.notify(alert_id, a, is_new)

    def _run(self, kind, fn):
        def work():
            store = AlertStore(self.db)
            try:
                self.events.put((kind, fn(store)))
            except Exception as exc:  # report any failure to the window instead of dying silently
                self.events.put(("error", f"{kind}: {type(exc).__name__}: {exc}"))
            finally:
                store.close()
        t = threading.Thread(target=work, daemon=True)
        t.start()
        return t

    # ----- actions
    def run_health(self):
        def fn(store):
            r = self.health_fn()
            self._record(r["alerts"], store, self._notifier(store))
            return r
        return self._run("health", fn)

    def snapshot_before(self):
        return self._run("snapshot_before", lambda store: str(self.save_fn(self.snapshot_fn(), "before")))

    def snapshot_after_and_diff(self):
        def fn(store):
            self.save_fn(self.snapshot_fn(), "after")
            alerts = self.diff_fn(self.load_fn("before"), self.load_fn("after"))
            self._record(alerts, store, self._notifier(store))
            return alerts
        return self._run("diff", fn)

    def start_watch(self, folder, use_defender=True, interval=5):
        from nitroguard.shields.downloads import DownloadWatcher, coverage_alert
        if self.watching:
            raise RuntimeError("already watching")
        self._stop.clear()
        base = self.analyzer
        analyzer = base if use_defender else (lambda p: base(p, use_defender=False))
        watcher = DownloadWatcher(folder, analyzer=analyzer)  # validates the folder in the caller's thread

        def fn(store):
            notifier = self._notifier(store)
            warned = False
            while not self._stop.is_set():
                if notifier is not None:
                    notifier.tick()
                for r in watcher.poll():
                    self._record(r.get("alerts", []), store, notifier)
                    self.events.put(("download", r))
                if watcher.coverage_incomplete and not warned:
                    warned = True
                    self._record([coverage_alert()], store, notifier)
                self._stop.wait(interval)
            return "stopped"
        self.events.put(("watch_started", folder))
        self._watch_thread = self._run("watch", fn)
        return self._watch_thread

    def stop_watch(self):
        self._stop.set()

    @property
    def watching(self):
        return self._watch_thread is not None and self._watch_thread.is_alive()

    def pending_alerts(self):
        store = AlertStore(self.db)
        try:
            rows = store.pending(minimum=INFO)
        finally:
            store.close()
        return sorted(rows, key=lambda r: (-RANK[r[1]["level"]], -r[0]))

    def mark(self, alert_id, status):
        store = AlertStore(self.db)
        try:
            store.mark(alert_id, status)
        finally:
            store.close()

    def emergency_steps(self):
        try:
            from nitroguard.shields.prevention import emergency
            return emergency()["steps"]
        except ImportError:
            return ["Desconecte a internet.", "Troque as senhas pelo celular.",
                    "Encerre sessões abertas.", "Rode o Defender Offline."]


def summary_level(rows):
    levels = [r[1]["level"] for r in rows]
    if not levels:
        return INFO
    return max(levels, key=lambda lv: RANK[lv])


def main(db=None, notify=True):
    import tkinter as tk
    from tkinter import filedialog, messagebox

    ctl = GuardController(db=db, notify=notify)
    root = tk.Tk()
    root.title("Nitro GameGuard")
    root.geometry(f"900x{max(560, min(820, root.winfo_screenheight() - 80))}")
    root.minsize(780, 700)
    root.configure(bg=BG)

    def label(parent, text, size=10, color=WHITE, bold=False, bg=PANEL):
        return tk.Label(parent, text=text, fg=color, bg=bg, font=(FONT, size, "bold" if bold else "normal"),
                        anchor="w", justify="left", wraplength=820)

    def button(parent, text, cmd, accent=False):
        return tk.Button(parent, text=text, command=cmd, bg=RED if accent else "#2A2A30", fg=WHITE,
                         activebackground="#FF335C", activeforeground=WHITE, relief="flat", padx=12, pady=6,
                         font=(FONT, 10, "bold" if accent else "normal"), cursor="hand2")

    def card(title):
        f = tk.Frame(root, bg=PANEL, highlightthickness=1, highlightbackground="#2A2A30")
        f.pack(fill="x", padx=16, pady=4)
        label(f, title, 12, bold=True).pack(fill="x", padx=12, pady=(8, 2))
        return f

    head = tk.Frame(root, bg=BG)
    head.pack(fill="x", padx=16, pady=(14, 2))
    tk.Label(head, text="Nitro", fg=RED, bg=BG, font=(FONT, 22, "bold")).pack(side="left")
    tk.Label(head, text="GameGuard", fg=WHITE, bg=BG, font=(FONT, 22, "bold")).pack(side="left", padx=(4, 0))
    status = tk.Label(head, text="  status: não verificado  ", fg=BG, bg=GRAY, font=(FONT, 10, "bold"))
    status.pack(side="right")
    tk.Frame(root, bg=RED, height=2).pack(fill="x", padx=16, pady=(0, 6))
    tk.Label(root, text="Complemento do Microsoft Defender. Avisa; não bloqueia, não apaga e não garante proteção total.",
             fg=GRAY, bg=BG, font=(FONT, 9)).pack(fill="x", padx=16)

    c1 = card("1 · Proteção do Windows")
    health_txt = label(c1, "Clique em verificar para ver o estado do Defender, firewall e proteções.", color=GRAY)
    health_txt.pack(fill="x", padx=12)
    button(c1, "Verificar agora", lambda: (health_txt.config(text="Verificando..."), ctl.run_health()),
           accent=True).pack(anchor="w", padx=12, pady=10)

    c2 = card("2 · Vigiar downloads")
    row = tk.Frame(c2, bg=PANEL)
    row.pack(fill="x", padx=12)
    folder_var = tk.StringVar()
    tk.Entry(row, textvariable=folder_var, bg="#0F0F12", fg=WHITE, insertbackground=WHITE, relief="flat",
             font=(FONT, 10)).pack(side="left", fill="x", expand=True, ipady=5)
    button(row, "Escolher pasta", lambda: folder_var.set(filedialog.askdirectory() or folder_var.get())).pack(side="left", padx=6)
    defender_var = tk.BooleanVar(value=True)
    tk.Checkbutton(c2, text="Pedir verificação ao Defender para programas e arquivos compactados", variable=defender_var,
                   bg=PANEL, fg=WHITE, selectcolor="#0F0F12", activebackground=PANEL, activeforeground=WHITE,
                   font=(FONT, 9)).pack(anchor="w", padx=12, pady=4)
    watch_txt = label(c2, "Parado.", color=GRAY)
    watch_txt.pack(fill="x", padx=12)

    def toggle_watch():
        if ctl.watching:
            ctl.stop_watch()
            watch_btn.config(text="Iniciar")
            watch_txt.config(text="Parando...")
            return
        folder = folder_var.get().strip()
        if not folder:
            messagebox.showinfo("Nitro GameGuard", "Escolha a pasta onde o Hydra salva os downloads.")
            return
        try:
            ctl.start_watch(folder, defender_var.get())
        except (OSError, ValueError) as exc:
            messagebox.showerror("Nitro GameGuard", f"Não foi possível vigiar essa pasta: {exc}")
            return
        watch_btn.config(text="Parar")
    watch_btn = button(c2, "Iniciar", toggle_watch, accent=True)
    watch_btn.pack(anchor="w", padx=12, pady=10)

    c3 = card("3 · Instalar um jogo")
    label(c3, "Antes de abrir o instalador, tire a foto. Depois da instalação, compare. O GameGuard mostra o que mudou "
              "(exclusões no Defender, programas na inicialização, tarefas, serviços, DLLs soltas).", color=GRAY).pack(fill="x", padx=12)
    r3 = tk.Frame(c3, bg=PANEL)
    r3.pack(anchor="w", padx=12, pady=10)
    diff_txt = label(c3, "", color=GRAY)
    button(r3, "Antes de instalar", lambda: (diff_txt.config(text="Tirando a foto..."), ctl.snapshot_before())).pack(side="left")
    button(r3, "Depois de instalar", lambda: (diff_txt.config(text="Comparando..."), ctl.snapshot_after_and_diff()),
           accent=True).pack(side="left", padx=8)
    diff_txt.pack(fill="x", padx=12, pady=(0, 4))

    c4 = tk.Frame(root, bg=PANEL, highlightthickness=1, highlightbackground="#2A2A30")
    c4.pack(fill="both", expand=True, padx=16, pady=6)
    top4 = tk.Frame(c4, bg=PANEL)
    top4.pack(fill="x", padx=12, pady=(10, 4))
    label(top4, "Alertas", 12, bold=True).pack(side="left")
    button(top4, "Emergência", lambda: messagebox.showwarning(
        "Centro de Emergência", "\n\n".join(f"{i}. {s}" for i, s in enumerate(ctl.emergency_steps(), 1)))).pack(side="right")
    r4 = tk.Frame(c4, bg=PANEL)
    r4.pack(side="bottom", anchor="w", padx=12, pady=(0, 10))
    detail = label(c4, "Selecione um alerta para ver o que fazer.", color=GRAY)
    detail.pack(side="bottom", fill="x", padx=12, pady=6)
    lst = tk.Listbox(c4, bg="#0F0F12", fg=WHITE, selectbackground="#3A1A22", relief="flat", font=(FONT, 10),
                     activestyle="none", height=5)
    lst.pack(fill="both", expand=True, padx=12)
    rows_cache = []

    def selected_id():
        sel = lst.curselection()
        return rows_cache[sel[0]][0] if sel else None

    def mark(status_value):
        i = selected_id()
        if i is not None:
            ctl.mark(i, status_value)
            refresh_alerts()
    button(r4, "Marcar como visto", lambda: mark("seen")).pack(side="left")
    button(r4, "Resolvido", lambda: mark("resolved")).pack(side="left", padx=6)
    button(r4, "Falso positivo", lambda: mark("false_positive")).pack(side="left")

    def on_select(_evt):
        sel = lst.curselection()
        if sel:
            p = rows_cache[sel[0]][1]
            detail.config(text=f"O que houve: {p['what']}\nPor que importa: {p['why']}\nO que fazer: {p['action']}",
                          fg=WHITE)
    lst.bind("<<ListboxSelect>>", on_select)

    def refresh_alerts():
        nonlocal rows_cache
        rows_cache = ctl.pending_alerts()
        lst.delete(0, "end")
        for i, p, repeats in rows_cache:
            extra = f"  (x{repeats + 1})" if repeats else ""
            lst.insert("end", f"[{LABEL[p['level']]}] {p['title']}{extra}")
            lst.itemconfig("end", fg=LEVEL_COLOR.get(p["level"], WHITE))
        lv = summary_level(rows_cache)
        text = {INFO: "tudo certo", "attention": "atenção", HIGH: "verificar", CRITICAL: "ação necessária",
                UNAVAILABLE: "sem proteção"}[lv]
        status.config(text=f"  status: {text}  ", bg=LEVEL_COLOR.get(lv, GRAY) if lv != INFO else "#2ECC71")

    def pump():
        try:
            while True:
                kind, data = ctl.events.get_nowait()
                if kind == "health":
                    lines = [a.line() for a in data["alerts"]] or ["[OK] Nenhum problema encontrado nas proteções verificadas."]
                    health_txt.config(text="\n".join(lines[:6]), fg=WHITE)
                elif kind == "snapshot_before":
                    diff_txt.config(text="Foto salva. Agora rode o instalador e depois clique em 'Depois de instalar'.", fg=WHITE)
                elif kind == "diff":
                    lines = [a.line() for a in data] or ["[OK] Nenhuma mudança suspeita encontrada."]
                    diff_txt.config(text="\n".join(lines[:6]), fg=WHITE)
                elif kind == "watch_started":
                    watch_txt.config(text=f"Vigiando: {data}", fg=WHITE)
                elif kind == "download":
                    watch_txt.config(text=f"Último arquivo: {data.get('file')} · resultado: {data.get('verdict')}", fg=WHITE)
                elif kind == "watch":
                    watch_txt.config(text="Parado.", fg=GRAY)
                    watch_btn.config(text="Iniciar")
                elif kind == "error":
                    messagebox.showerror("Nitro GameGuard", data)
                    if not ctl.watching:
                        watch_btn.config(text="Iniciar")
                refresh_alerts()
        except queue.Empty:
            pass
        root.after(300, pump)

    def periodic_refresh():
        refresh_alerts()
        root.after(5000, periodic_refresh)

    def on_close():
        ctl.stop_watch()
        root.destroy()
    root.protocol("WM_DELETE_WINDOW", on_close)
    refresh_alerts()
    root.after(300, pump)
    root.after(5000, periodic_refresh)
    root.mainloop()
    return 0
