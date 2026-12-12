# Como a interface conversa com o motor (para o José)

A interface é do José (decisão de 2026-12-12). Os agentes não mudam a aparência. Este é o contrato entre qualquer tela e o motor. Ele já existe e é testado sem tela: `nitroguard/ui/gui.py`, classe `GuardController`.

```python
from nitroguard.ui.gui import GuardController, summary_level
ctl = GuardController(notify=True)        # db=None usa %LOCALAPPDATA%\NitroGameGuard\alerts.db
```

## Ações (rodam em segundo plano; a tela nunca trava)

| Método | O que faz | Evento que chega depois |
| --- | --- | --- |
| `ctl.run_health()` | Verifica Defender, firewall e proteções | `("health", relatório)` |
| `ctl.start_watch(pasta, use_defender=True, interval=5)` | Vigia a pasta de downloads | `("watch_started", pasta)` e depois `("download", relatório)` por arquivo |
| `ctl.stop_watch()` / `ctl.watching` | Para / está vigiando? | `("watch", "stopped")` |
| `ctl.snapshot_before()` | Foto do sistema antes de instalar | `("snapshot_before", caminho)` |
| `ctl.snapshot_after_and_diff()` | Foto depois e comparação | `("diff", lista de alertas)` |
| `ctl.pending_alerts()` | Alertas ainda não resolvidos, o mais grave primeiro | (retorno direto) |
| `ctl.mark(id, status)` | `"seen"`, `"resolved"` ou `"false_positive"` | (retorno direto) |
| `ctl.emergency_steps()` | Passos de emergência | (retorno direto) |
| `summary_level(ctl.pending_alerts())` | Pior nível atual, para a cor do status | (retorno direto) |

Qualquer falha chega como `("error", "texto")`.

## Como a tela recebe os eventos

A tela lê a fila `ctl.events` de tempos em tempos (no tkinter, `root.after(300, ...)`). Ela nunca chama o motor direto na thread da tela:

```python
import queue
def pump():
    try:
        while True:
            kind, data = ctl.events.get_nowait()
            ...  # atualizar a tela
    except queue.Empty:
        pass
    root.after(300, pump)
```

## Formato de um alerta

Campos `level`, `code`, `title`, `what`, `why`, `action`, `subject` e `created` (`contracts/alert.schema.json`).

| Nível | Rótulo | Sugestão de uso |
| --- | --- | --- |
| `critical` | CRITICO | Destaque máximo |
| `high` | ALTO | Destaque forte |
| `attention` | ATENCAO | Aviso |
| `info` | INFO | Discreto |
| `unavailable` | SEM PROTECAO | Tratado como crítico |

Regras de texto que a tela deve manter:

- nunca mostrar "seguro";
- "sem detecção" não é garantia;
- métrica indisponível aparece como N/D.

As cores e o layout são livres.
