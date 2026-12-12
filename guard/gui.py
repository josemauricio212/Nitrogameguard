"""Experimental native desktop UI. No elevation, no execution of downloads."""
import json
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from .alerts import AlertStore, INFO
from .downloads import DownloadWatcher, analyze_download, coverage_alert
from .health import report
from .prevention import execution, personal, emergency
from .integrity import baseline, compare, load_manifest

BG="#10141e"
PANEL="#181f2c"
LINE="#273244"
TEXT="#e8edf5"
MUTED="#a1afc4"
ACCENT="#39baf4"
WARN="#f5bf63"
RED="#ff8585"

VERDICTS={"threat_detected":"Ameaça registrada pelo Defender",
          "no_detection":"Sem detecção — não é garantia de segurança",
          "inconclusive":"Inconclusivo",
          "n/a":"Não aplicável"}
POLICY={"off":"Desativado","audit":"Auditoria","enforced":"Em aplicação","unknown":"Desconhecido"}

def verdict_label(value):
    return VERDICTS.get(value,"Não verificado")

def record_alerts(alerts, store_factory=AlertStore):
    if not alerts:
        return
    store=store_factory()
    try:
        for alert in alerts:
            store.record(alert)
    finally:
        store.close()

def scan_report(path, use_defender, analyzer=analyze_download):
    result=analyzer(Path(path),use_defender=use_defender)
    record_alerts(result.get("alerts",[]))
    return result

class App:
    def __init__(self, root):
        self.root=root
        root.title("NitroGameGuard | Central de segurança")
        root.geometry("1100x720")
        root.minsize(870,600)
        root.configure(bg=BG)
        self.messages=queue.Queue(maxsize=32)
        self.stop_event=threading.Event()
        self.worker=None
        self.closing=False
        self.buttons=[]
        self.page="Visão geral"
        self.values={}
        self.history=[]
        self.folder=tk.StringVar()
        self.auto=tk.BooleanVar(value=False)
        self.existing=tk.BooleanVar(value=False)
        self.interval=tk.StringVar(value="15")
        self.status=tk.StringVar(value="Pronto para consulta • Nenhuma proteção verificada")
        self.setup_style()
        self.build()
        self.show("Visão geral")
        root.protocol("WM_DELETE_WINDOW",self.close)
        root.after(100,self.drain)

    def setup_style(self):
        s=ttk.Style(self.root)
        s.theme_use("clam")
        s.configure("TButton",background=LINE,foreground=TEXT,padding=(12,8),borderwidth=0,font=("Segoe UI",10))
        s.map("TButton",background=[("active","#364a60"),("disabled",PANEL)],foreground=[("disabled",MUTED)])
        s.configure("Accent.TButton",background=ACCENT,foreground=BG)
        s.map("Accent.TButton",background=[("active","#76d7ff"),("disabled",LINE)])
        s.configure("TCheckbutton",background=PANEL,foreground=TEXT,font=("Segoe UI",10))
        s.map("TCheckbutton",background=[("active",PANEL)],foreground=[("disabled",MUTED)])
        s.configure("TEntry",fieldbackground=BG,foreground=TEXT,insertcolor=TEXT)
        s.configure("TCombobox",fieldbackground=BG,foreground=TEXT,background=LINE)

    def text(self,parent,value,**kw):
        opts=dict(bg=parent.cget("bg"),fg=TEXT,font=("Segoe UI",11),anchor="w",justify="left")
        opts.update(kw)
        return tk.Label(parent,text=value,**opts)

    def build(self):
        sidebar=tk.Frame(self.root,bg=PANEL,width=216)
        sidebar.pack(side="left",fill="y")
        sidebar.pack_propagate(False)
        self.text(sidebar,"NITRO",font=("Segoe UI",23,"bold"),fg=ACCENT).pack(anchor="w",padx=20,pady=(24,0))
        self.text(sidebar,"GAMEGUARD",font=("Segoe UI",14,"bold")).pack(anchor="w",padx=20)
        self.text(sidebar,"ALPHA  •  EXPERIMENTAL",fg=MUTED,font=("Segoe UI",9)).pack(anchor="w",padx=20,pady=(4,24))
        self.nav={}
        for name in ("Visão geral","Downloads","Analisar arquivo","Execução","Contas pessoais","Integridade","Alertas","Emergência"):
            b=tk.Button(sidebar,text=name,anchor="w",padx=18,pady=10,relief="flat",bd=0,
                        bg=PANEL,fg=TEXT,activebackground=LINE,activeforeground=TEXT,
                        font=("Segoe UI",11),command=lambda n=name:self.show(n))
            b.pack(fill="x",padx=8,pady=2)
            self.nav[name]=b
        self.text(sidebar,"Local • Sem telemetria\nNão substitui o Defender",fg=MUTED,font=("Segoe UI",9)).pack(side="bottom",anchor="w",padx=20,pady=20)
        main=tk.Frame(self.root,bg=BG)
        main.pack(side="left",fill="both",expand=True)
        self.footer=tk.Frame(main,bg=PANEL)
        self.footer.pack(side="bottom",fill="x")
        self.text(self.footer,"",textvariable=self.status,fg=MUTED,font=("Segoe UI",10)).pack(side="left",padx=14,pady=10)
        ttk.Button(self.footer,text="Parar",command=self.stop).pack(side="right",padx=10,pady=5)
        self.content=tk.Frame(main,bg=BG)
        self.content.pack(fill="both",expand=True,padx=26,pady=22)

    def button(self,parent,label,command,accent=False):
        b=ttk.Button(parent,text=label,command=command,style="Accent.TButton" if accent else "TButton")
        b.pack(side="left",padx=(0,8),pady=4)
        self.buttons.append(b)
        if self.worker is not None:
            b.configure(state="disabled")
        return b

    def panel(self):
        p=tk.Frame(self.content,bg=PANEL,padx=16,pady=14)
        p.pack(fill="x",pady=(0,12))
        return p

    def show(self,page):
        self.page=page
        for name,b in self.nav.items():
            b.configure(bg=LINE if name==page else PANEL,fg=ACCENT if name==page else TEXT)
        for w in self.content.winfo_children():
            w.destroy()
        self.buttons=[]
        self.text(self.content,page,font=("Segoe UI",25,"bold")).pack(anchor="w")
        self.text(self.content,"Proteção complementar • Resultados inconclusivos não são aprovação",
                  fg=MUTED,font=("Segoe UI",10)).pack(anchor="w",pady=(4,18))
        p=self.panel()
        if page=="Visão geral":
            self.text(p,"ESTADO DO WINDOWS",fg=ACCENT,font=("Segoe UI",10,"bold")).pack(anchor="w")
            self.summary=tk.Label(p,bg=PANEL,fg=WARN,font=("Segoe UI",16,"bold"),justify="left",anchor="w")
            self.summary.pack(fill="x",pady=8)
            self.update_summary()
            self.text(p,"O Guard não bloqueia processos por conta própria.",fg=MUTED).pack(anchor="w")
            self.button(p,"Consultar segurança",lambda:self.run("Visão geral",self.health_job),True)
        elif page=="Downloads":
            self.text(p,"PASTA MONITORADA",fg=ACCENT).pack(anchor="w")
            row=tk.Frame(p,bg=PANEL);row.pack(fill="x",pady=4)
            ttk.Entry(row,textvariable=self.folder).pack(side="left",fill="x",expand=True,padx=(0,8))
            self.button(row,"Selecionar",self.pick_folder)
            ttk.Checkbutton(p,text="Solicitar análise ao Defender (pode remediar)",variable=self.auto).pack(anchor="w",pady=4)
            ttk.Checkbutton(p,text="Incluir arquivos existentes",variable=self.existing).pack(anchor="w")
            row=tk.Frame(p,bg=PANEL);row.pack(fill="x",pady=6)
            self.text(row,"Intervalo (s):").pack(side="left",padx=(0,8))
            ttk.Combobox(row,values=["5","15","30","60"],textvariable=self.interval,state="readonly",width=6).pack(side="left",padx=(0,16))
            self.button(row,"Iniciar monitoramento",self.start_watch,True)
            self.text(p,"Monitoramento por amostras. Não confirma conclusão nem bloqueia execução.",fg=MUTED,wraplength=620).pack(anchor="w")
        elif page=="Analisar arquivo":
            self.text(p,"Selecione um arquivo. Ele nunca será executado pelo Guard.",wraplength=620).pack(anchor="w")
            self.button(p,"Inspecionar sem Defender",lambda:self.pick_scan(False))
            self.button(p,"Solicitar análise ao Defender",lambda:self.pick_scan(True),True)
        elif page=="Execução":
            self.text(p,"Consulta a política nativa e os eventos Code Integrity (última hora).",wraplength=620).pack(anchor="w")
            self.button(p,"Consultar controle de execução",lambda:self.run(page,execution),True)
        elif page=="Contas pessoais":
            self.text(p,"Diagnóstico de privilégios. Não lê senhas, cookies ou tokens. Não prova isolamento.",wraplength=620).pack(anchor="w")
            self.button(p,"Consultar recomendações",lambda:self.run(page,personal),True)
        elif page=="Integridade":
            self.text(p,"Compare arquivos escolhidos com um manifesto local confiável. Não é backup.",wraplength=620).pack(anchor="w")
            self.button(p,"Criar manifesto",self.pick_baseline)
            self.button(p,"Comparar manifesto",self.pick_compare,True)
        elif page=="Alertas":
            self.text(p,"Histórico local de alertas pendentes (até 100 exibidos).",wraplength=620).pack(anchor="w")
            self.button(p,"Atualizar histórico",lambda:self.run(page,self.alert_job),True)
        else:
            self.text(p,"Suspeita de infecção? Não faça novos logins no computador afetado.",fg=WARN,wraplength=620).pack(anchor="w")
            self.button(p,"Exibir procedimentos",lambda:self.run(page,emergency),True)
        self.text(self.content,"RESULTADOS",fg=MUTED,font=("Segoe UI",10,"bold")).pack(anchor="w",pady=(3,6))
        frame=tk.Frame(self.content,bg=PANEL)
        frame.pack(fill="both",expand=True)
        scroll=ttk.Scrollbar(frame)
        scroll.pack(side="right",fill="y")
        self.output=tk.Text(frame,bg=PANEL,fg=TEXT,relief="flat",padx=14,pady=12,wrap="word",font=("Segoe UI",11),yscrollcommand=scroll.set)
        self.output.pack(side="left",fill="both",expand=True)
        scroll.configure(command=self.output.yview)
        self.render()

    def update_summary(self):
        r=self.values.get("Visão geral")
        if not r:
            value="NÃO VERIFICADO"
        else:
            value=("Defender consultado: utilizável" if r.get("defender_usable") else "Defender indisponível ou não utilizável")
            value+="\nApp Control: "+POLICY.get(r.get("execution_control"),"Desconhecido")
        self.summary.configure(text=value)

    def render(self):
        self.output.configure(state="normal")
        self.output.delete("1.0","end")
        r=self.values.get(self.page)
        if r is not None:
            self.output.insert("end",json.dumps(r,ensure_ascii=False,indent=2,default=lambda a:vars(a)))
        else:
            self.output.insert("end","Nenhuma consulta realizada nesta seção.")
        self.output.configure(state="disabled")
        if self.page=="Visão geral":
            self.update_summary()

    def pick_folder(self):
        p=filedialog.askdirectory()
        if p:
            self.folder.set(p)

    def pick_scan(self,use_defender):
        p=filedialog.askopenfilename()
        if not p:
            return
        if use_defender and not messagebox.askyesno("Defender","O Defender pode remediar ou colocar o arquivo em quarentena. Continuar?"):
            return
        self.run("Analisar arquivo",lambda:scan_report(p,use_defender))

    def pick_baseline(self):
        paths=list(filedialog.askopenfilenames())
        if not paths:
            return
        target=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON","*.json")])
        if not target:
            return
        def job():
            data=baseline(paths)
            # Exclusive creation: never replace an existing manifest.
            with open(target,"x",encoding="utf-8") as f:
                json.dump(data,f,ensure_ascii=False,indent=2)
            return {"status":"Manifesto criado","files":len(paths),"note":"Guarde uma cópia confiável separada. Não é autenticado."}
        self.run("Integridade",job)

    def pick_compare(self):
        p=filedialog.askopenfilename(filetypes=[("JSON","*.json")])
        if not p:
            return
        if messagebox.askyesno("Manifesto confiável","O manifesto informa quais arquivos serão lidos. Confirma que é seu e confiável?"):
            self.run("Integridade",lambda:compare(load_manifest(p)))

    def health_job(self):
        r=report()
        record_alerts(r.get("alerts",[]))
        return r

    def alert_job(self):
        store=AlertStore()
        try:
            rows=store.pending(minimum=INFO)
            return {"total":len(rows),"alertas":[{"id":i,"repetições":n,**p} for i,p,n in rows[-100:]]}
        finally:
            store.close()

    def start_watch(self):
        folder=self.folder.get().strip()
        if not folder:
            messagebox.showwarning("Downloads","Selecione a pasta.")
            return
        use=self.auto.get()
        existing=self.existing.get()
        interval=int(self.interval.get())
        if use and not messagebox.askyesno("Defender","Análises automáticas podem causar remediação pelo Defender. Continuar?"):
            return
        def job():
            watcher=DownloadWatcher(folder,analyzer=lambda p:analyze_download(p,use_defender=use),scan_existing=existing)
            recent=[]
            while not self.stop_event.is_set():
                results=watcher.poll()
                if watcher.coverage_incomplete:
                    record_alerts([coverage_alert()])
                for r in results:
                    record_alerts(r.get("alerts",[]))
                    recent.append({"arquivo":r.get("file"),"resultado":verdict_label(r.get("verdict")),
                                   "alertas":r.get("alerts",[]),"observação":r.get("note")})
                recent=recent[-20:]
                self.messages.put(("result","Downloads",{"pendentes":watcher.pending,
                    "cobertura":"incompleta" if watcher.coverage_incomplete else "amostragem limitada",
                    "defender_solicitado":use,"recentes":list(recent)}))
                self.stop_event.wait(interval)
            return {"status":"Monitoramento encerrado","recentes":recent}
        self.run("Downloads",job)

    def run(self,page,job):
        if self.worker is not None or self.closing:
            return
        self.stop_event.clear()
        for b in self.buttons:
            b.configure(state="disabled")
        self.status.set("Em andamento • "+page)
        def work():
            try:
                result=job()
                self.messages.put(("result",page,result))
            except Exception as exc:
                self.messages.put(("result",page,{"status":"Falha ou indisponível","tipo":type(exc).__name__,
                    "note":"Confira permissões, arquivos e provedores. Nenhuma conclusão de segurança."}))
            finally:
                self.messages.put(("done",page,None))
        self.worker=threading.Thread(target=work,daemon=False)
        self.worker.start()

    def drain(self):
        try:
            while True:
                kind,page,data=self.messages.get_nowait()
                if kind=="result":
                    self.values[page]=data
                    if page==self.page:
                        self.render()
                else:
                    self.worker=None
                    self.status.set("Pronto • Consulte os resultados")
                    for b in self.buttons:
                        b.configure(state="normal")
        except queue.Empty:
            pass
        if self.closing and self.worker is None:
            self.root.destroy()
        else:
            self.root.after(100,self.drain)

    def stop(self):
        if self.worker is not None:
            self.stop_event.set()
            self.status.set("Parada solicitada • Aguarde a operação em curso")

    def close(self):
        if self.worker is None:
            self.root.destroy()
        elif messagebox.askyesno("Encerrar","Parar o monitor e fechar após a operação em curso?"):
            self.closing=True
            self.stop()

def main():
    root=tk.Tk()
    App(root)
    root.mainloop()

if __name__=="__main__":
    main()
