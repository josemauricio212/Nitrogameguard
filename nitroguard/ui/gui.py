"""Nitro GameGuard graphical interface (tkinter, standard library only).

The window never touches Windows settings. Long operations run in worker
threads; only the main thread touches widgets (results arrive through a
queue). Each thread opens its own AlertStore because SQLite connections
are per-thread.
"""
import queue
import threading
from nitroguard.core.alerts import CRITICAL, HIGH, INFO, LABEL, RANK, UNAVAILABLE, AlertStore

from nitroguard.ui import brand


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
    from tkinter import filedialog, messagebox, font as tkfont
    b = brand
    ctl = GuardController(db=db, notify=notify)
    root = tk.Tk()
    root.title("NitroGameGuard")
    root.geometry(f"{min(1200, max(900, root.winfo_screenwidth()-80))}x{min(780, max(600, root.winfo_screenheight()-90))}")
    root.minsize(900, 580)
    root.configure(bg=b.BG)
    family = b.FONT if b.FONT in tkfont.families(root) else b.FALLBACK
    if family not in tkfont.families(root):
        family = "TkDefaultFont"
    def label(parent,text,size=10,fg=b.INK,bg=b.WHITE,bold=False,wrap=0):
        return tk.Label(parent,text=text,font=(family,size,"bold" if bold else "normal"),
                        fg=fg,bg=bg,anchor="w",justify="left",wraplength=wrap)
    def button(parent,text,cmd,primary=False):
        return tk.Button(parent,text=text,command=cmd,
            bg=b.GREEN if primary else b.MINT,fg=b.WHITE if primary else b.GREEN,
            activebackground=b.HOVER if primary else b.BORDER,
            activeforeground=b.WHITE if primary else b.GREEN,
            font=(family,10,"bold"),relief="flat",bd=0,padx=12,pady=7,
            cursor="hand2",highlightthickness=1,highlightbackground=b.BORDER,highlightcolor=b.GREEN)
    def card(parent,title):
        box=tk.Frame(parent,bg=b.WHITE,highlightthickness=1,highlightbackground=b.BORDER)
        box.pack(fill="x",pady=(0,12))
        label(box,title,13,bold=True).pack(fill="x",padx=16,pady=(12,5))
        return box
    def body_label(parent,text):
        w=label(parent,text,fg=b.MUTED,wrap=380)
        w.pack(fill="x",padx=16,pady=(0,8))
        parent.bind("<Configure>",lambda e:w.configure(wraplength=max(140,e.width-36)),add="+")
        return w

    header=tk.Frame(root,bg=b.WHITE,highlightthickness=1,highlightbackground=b.BORDER)
    header.pack(fill="x")
    logo=tk.Canvas(header)
    b.draw_logo(logo,48,b.WHITE)
    logo.pack(side="left",padx=(20,8),pady=12)
    word=tk.Frame(header,bg=b.WHITE)
    word.pack(side="left")
    label(word,"NitroGameGuard",20,bold=True).pack(anchor="w")
    label(word,"SEGURANÇA COMPLEMENTAR",9,b.MUTED).pack(anchor="w")
    header_status=label(header,"Estado não verificado",10,b.MUTED,b.BG,bold=True)
    header_status.pack(side="right",padx=20,ipadx=10,ipady=6)

    # Scrollable body retains every control on smaller screens.
    outer=tk.Frame(root,bg=b.BG)
    outer.pack(fill="both",expand=True)
    sidebar=tk.Frame(outer,bg=b.WHITE,width=190,highlightthickness=1,highlightbackground=b.BORDER)
    sidebar.pack(side="left",fill="y")
    sidebar.pack_propagate(False)
    label(sidebar,"ESPAÇO DE TRABALHO",9,b.MUTED,bold=True).pack(anchor="w",padx=14,pady=(24,12))
    nav_buttons={}
    canvas=tk.Canvas(outer,bg=b.BG,highlightthickness=0)
    scroll=tk.Scrollbar(outer,orient="vertical",command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right",fill="y")
    canvas.pack(side="left",fill="both",expand=True)
    page=tk.Frame(canvas,bg=b.BG)
    window=canvas.create_window((0,0),window=page,anchor="nw")
    page.bind("<Configure>",lambda e:canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.bind("<Configure>",lambda e:canvas.itemconfigure(window,width=e.width))
    intro=tk.Frame(page,bg=b.BG)
    intro.pack(fill="x",padx=20,pady=(18,12))
    heading=label(intro,"Visão geral",25,bg=b.BG,bold=True)
    heading.pack(anchor="w")
    subtitle=label(intro,"Acompanhe a proteção do Windows e as atividades observadas.",10,b.MUTED,b.BG,wrap=520)
    subtitle.pack(anchor="w")
    intro.bind("<Configure>",lambda e:subtitle.config(wraplength=max(180,e.width-10)))
    metrics=tk.Frame(page,bg=b.BG)
    metrics.pack(fill="x",padx=20,pady=(0,12))
    def metric(title,initial,col):
        m=tk.Frame(metrics,bg=b.WHITE,highlightthickness=1,highlightbackground=b.BORDER)
        m.grid(row=0,column=col,sticky="nsew",padx=(0,8) if col<2 else 0)
        metrics.columnconfigure(col,weight=1,uniform="metrics")
        label(m,title,10,b.MUTED).pack(anchor="w",padx=12,pady=(10,3))
        v=label(m,initial,15,bold=True,wrap=145)
        v.pack(anchor="w",padx=12,pady=(0,12))
        return v
    health_metric=metric("Proteção Windows","Não verificada",0)
    watch_metric=metric("Downloads","Parado",1)
    alert_metric=metric("Alertas pendentes","N/D",2)

    columns=tk.Frame(page,bg=b.BG)
    columns.pack(fill="both",expand=True,padx=20)
    columns.columnconfigure(0,weight=1,uniform="cols")
    columns.columnconfigure(1,weight=1,uniform="cols")
    left=tk.Frame(columns,bg=b.BG)
    left.grid(row=0,column=0,sticky="nsew",padx=(0,6))
    right=tk.Frame(columns,bg=b.BG)
    right.grid(row=0,column=1,sticky="nsew",padx=(6,0))
    c1=card(left,"Proteção do Windows")
    health_txt=body_label(c1,"Verifique o Defender, firewall e demais proteções disponíveis.")
    button(c1,"Verificar agora",lambda:(health_txt.config(text="Verificando..."),ctl.run_health()),True).pack(anchor="w",padx=16,pady=(0,12))
    c2=card(left,"Monitor de downloads")
    folder_var=tk.StringVar()
    row=tk.Frame(c2,bg=b.WHITE)
    row.pack(fill="x",padx=16,pady=(2,6))
    tk.Entry(row,textvariable=folder_var,bg=b.BG,fg=b.INK,insertbackground=b.INK,
             relief="flat",font=(family,10),highlightthickness=1,highlightbackground=b.BORDER).pack(side="left",fill="x",expand=True,ipady=6)
    button(row,"Pasta",lambda:folder_var.set(filedialog.askdirectory() or folder_var.get())).pack(side="left",padx=(6,0))
    defender_var=tk.BooleanVar(value=True)
    tk.Checkbutton(c2,text="Verificação pelo Defender",variable=defender_var,bg=b.WHITE,fg=b.INK,
                   selectcolor=b.WHITE,activebackground=b.WHITE,activeforeground=b.INK,font=(family,10)).pack(anchor="w",padx=12)
    watch_txt=body_label(c2,"Monitor parado.")
    def toggle_watch():
        if ctl.watching:
            ctl.stop_watch()
            watch_txt.config(text="Parando...")
            return
        folder=folder_var.get().strip()
        if not folder:
            messagebox.showinfo("NitroGameGuard","Escolha a pasta de downloads.")
            return
        try:
            ctl.start_watch(folder,defender_var.get())
        except (OSError,ValueError,RuntimeError) as exc:
            messagebox.showerror("NitroGameGuard",str(exc))
            return
        watch_btn.config(text="Parar")
    watch_btn=button(c2,"Iniciar monitor",toggle_watch,True)
    watch_btn.pack(anchor="w",padx=16,pady=(0,12))

    c3=card(left,"Antes e depois da instalação")
    body_label(c3,"Compare mudanças no sistema após instalar apenas programas de origem confiável.")
    actions=tk.Frame(c3,bg=b.WHITE)
    actions.pack(anchor="w",padx=16,pady=(0,8))
    diff_txt=body_label(c3,"Nenhuma comparação nesta sessão.")
    button(actions,"Antes",lambda:(diff_txt.config(text="Coletando..."),ctl.snapshot_before())).pack(side="left",padx=(0,6))
    button(actions,"Depois / comparar",lambda:(diff_txt.config(text="Comparando..."),ctl.snapshot_after_and_diff()),True).pack(side="left")

    c4=card(right,"Alertas e histórico pendente")
    status=label(c4,"Estado não verificado",10,b.MUTED,b.BG,bold=True)
    status.pack(fill="x",padx=16,pady=(0,8),ipady=5)
    lst=tk.Listbox(c4,bg=b.BG,fg=b.INK,selectbackground=b.MINT,selectforeground=b.INK,
                   relief="flat",font=(family,10),activestyle="none",height=7,exportselection=False)
    lst.pack(fill="x",padx=16)
    detail=body_label(c4,"Selecione um alerta para ver os detalhes.")
    rows_cache=[]
    verified=False
    health_level=None
    def mark(value):
        sel=lst.curselection()
        if sel and sel[0]<len(rows_cache):
            ctl.mark(rows_cache[sel[0]][0],value)
            refresh_alerts()
    def on_select(_event):
        sel=lst.curselection()
        if sel and sel[0]<len(rows_cache):
            p=rows_cache[sel[0]][1]
            detail.config(text=f"O que houve: {p['what']}\nPor que importa: {p['why']}\nO que fazer: {p['action']}")
    lst.bind("<<ListboxSelect>>",on_select)
    actions=tk.Frame(c4,bg=b.WHITE)
    actions.pack(fill="x",padx=16,pady=(0,6))
    button(actions,"Visto",lambda:mark("seen")).pack(side="left",padx=(0,6))
    button(actions,"Resolvido",lambda:mark("resolved")).pack(side="left",padx=(0,6))
    button(c4,"Falso positivo",lambda:mark("false_positive")).pack(anchor="w",padx=16,pady=(0,12))
    c5=card(right,"Central de emergência")
    body_label(c5,"Consulte orientações em caso de atividade suspeita ou comprometimento de conta.")
    button(c5,"Ver orientações",lambda:messagebox.showwarning("Centro de emergência","\n\n".join(f"{i}. {s}" for i,s in enumerate(ctl.emergency_steps(),1)))).pack(anchor="w",padx=16,pady=(0,12))
    footer=label(page,"Complemento do Defender. Ausência de detecção não comprova segurança. Não bloqueia nem apaga arquivos.",9,b.MUTED,b.BG,wrap=720)
    footer.pack(fill="x",padx=20,pady=(0,16))
    page.bind("<Configure>",lambda e:footer.config(wraplength=max(180,e.width-40)),add="+")
    pages={
        "Visão geral":("Acompanhe a proteção do Windows e as atividades observadas.",None),
        "Proteção":("Verifique a cobertura das proteções nativas.",c1),
        "Downloads":("Selecione uma pasta e acompanhe arquivos observados.",c2),
        "Instalações":("Compare o sistema antes e depois de instalações legítimas.",c3),
        "Alertas":("Revise evidências e ações recomendadas.",c4),
        "Emergência":("Consulte orientações de resposta a incidentes.",c5),
    }
    def navigate(name):
        heading.config(text=name)
        subtitle.config(text=pages[name][0])
        for key,nav in nav_buttons.items():
            active=key==name
            nav.config(bg=b.MINT if active else b.WHITE,fg=b.GREEN if active else b.INK,
                       font=(family,10,"bold" if active else "normal"))
        for panel in (c1,c2,c3,c4,c5):
            panel.pack_forget()
        left.grid_forget()
        right.grid_forget()
        metrics.pack_forget()
        focus=pages[name][1]
        if focus is None:
            metrics.pack(fill="x",padx=20,pady=(0,12),before=columns)
            left.grid(row=0,column=0,columnspan=1,sticky="nsew",padx=(0,6))
            right.grid(row=0,column=1,columnspan=1,sticky="nsew",padx=(6,0))
            for panel in (c1,c2,c3,c4,c5):
                panel.pack(fill="x",pady=(0,12))
        else:
            focus.master.grid(row=0,column=0,columnspan=2,sticky="nsew",padx=0)
            focus.pack(fill="x",pady=(0,12))
        canvas.yview_moveto(0)
    for name in pages:
        nav=tk.Button(sidebar,text=name,command=lambda n=name:navigate(n),anchor="w",
                      bg=b.WHITE,fg=b.INK,activebackground=b.MINT,activeforeground=b.GREEN,
                      relief="flat",bd=0,padx=12,pady=10,font=(family,10),
                      highlightthickness=1,highlightbackground=b.WHITE,highlightcolor=b.GREEN,
                      cursor="hand2")
        nav.pack(fill="x",padx=10,pady=2)
        nav_buttons[name]=nav
    label(sidebar,"ALPHA / LOCAL",9,b.MUTED,bold=True).pack(side="bottom",anchor="w",padx=14,pady=18)
    navigate("Visão geral")

    def refresh_alerts():
        nonlocal rows_cache
        sel=lst.curselection()
        prev=rows_cache[sel[0]][0] if sel and sel[0]<len(rows_cache) else None
        rows_cache=ctl.pending_alerts()
        lst.delete(0,"end")
        for index,(aid,p,repeats) in enumerate(rows_cache):
            extra=f" (x{repeats+1})" if repeats else ""
            lst.insert("end",f"[{LABEL[p['level']]}] {p['title']}{extra}")
            lst.itemconfig("end",fg=b.LEVEL_COLOR.get(p["level"],b.INK))
            if aid==prev:
                lst.selection_set(index)
        if not lst.curselection():
            detail.config(text="Selecione um alerta para ver os detalhes.")
        alert_metric.config(text=str(len(rows_cache)))
        pending_level=summary_level(rows_cache)
        current_level=max((pending_level,health_level or INFO),key=lambda lv:RANK[lv])
        text,fg,bg=b.alert_status(current_level,verified)
        status.config(text=text,fg=fg,bg=bg)
        header_status.config(text=text,fg=fg,bg=bg)
    def pump():
        nonlocal verified, health_level
        try:
            while True:
                kind,data=ctl.events.get_nowait()
                if kind=="health":
                    verified=bool(data.get("defender_usable"))
                    health_level=data.get("overall") if data.get("overall") in RANK else UNAVAILABLE
                    health_metric.config(text="Consultada" if verified else "Atenção / N/D",fg=b.GREEN if verified else b.DANGER)
                    lines=[a.line() for a in data["alerts"]] or ["Nenhum problema encontrado nas proteções verificadas."]
                    health_txt.config(text="\n".join(lines[:6]))
                elif kind=="snapshot_before":
                    diff_txt.config(text="Foto salva. Compare após uma instalação legítima.")
                elif kind=="diff":
                    diff_txt.config(text="\n".join([a.line() for a in data][:6]) or "Nenhuma mudança suspeita observada.")
                elif kind=="watch_started":
                    watch_metric.config(text="Monitorando",fg=b.GREEN)
                    watch_txt.config(text=f"Vigiando: {data}")
                elif kind=="download":
                    watch_txt.config(text=f"Último arquivo: {data.get('file')} · {data.get('verdict')}")
                elif kind=="watch":
                    watch_txt.config(text="Monitor parado.")
                    watch_metric.config(text="Parado",fg=b.INK)
                    watch_btn.config(text="Iniciar monitor")
                elif kind=="error":
                    messagebox.showerror("NitroGameGuard",data)
                    if str(data).startswith("health:"):
                        verified=False
                        health_level=UNAVAILABLE
                        health_metric.config(text="N/D / erro",fg=b.DANGER)
                        health_txt.config(text="Consulta indisponível. Tente novamente.")
                    if str(data).startswith("watch:"):
                        watch_metric.config(text="Parado / erro",fg=b.DANGER)
                        watch_btn.config(text="Iniciar monitor")
                refresh_alerts()
        except queue.Empty:
            pass
        root.after(300,pump)
    def periodic_refresh():
        refresh_alerts()
        root.after(5000,periodic_refresh)
    def close():
        ctl.stop_watch()
        root.destroy()
    def wheel(event):
        if isinstance(event.widget,tk.Listbox):
            return
        delta=getattr(event,"delta",0)
        direction=-1 if getattr(event,"num",None)==4 or delta>0 else 1
        if delta or getattr(event,"num",None) in (4,5):
            canvas.yview_scroll(direction,"units")
            return "break"
    root.bind("<MouseWheel>",wheel,add="+")
    root.bind("<Button-4>",wheel,add="+")
    root.bind("<Button-5>",wheel,add="+")
    root.protocol("WM_DELETE_WINDOW",close)
    refresh_alerts()
    root.after(300,pump)
    root.after(5000,periodic_refresh)
    root.mainloop()
    return 0
