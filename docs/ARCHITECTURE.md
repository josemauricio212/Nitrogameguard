# Arquitetura do NitroGameGuard

Fluxo único: **sensor → evento → regra → veredito → alerta gravado → notificação/interface**.

```
nitroguard/
├─ core/       alerts.py: níveis, Alert, AlertStore (SQLite, dedupe de 10 min)
├─ windows/    powershell.py (ps, read_events), health.py (Defender, firewall, SAC)
├─ engine/     scan.py: pedido ao Defender, correlação de detecção, veredito
├─ shields/    downloads, install (Install Diff), accounts, behavior, network,
│              integrity, monitor (Sysmon), prevention, lab (dados fictícios)
├─ recovery/   quarantine.py (retenção manual, não é quarentena de malware)
├─ notify/     notifier.py (toast, modo jogo, repetição de críticos)
├─ ui/         gui.py (tkinter, tema Nitro)
└─ cli.py      python -m nitroguard <comando>
contracts/     alert.schema.json, verdict.md
tests/         unitários, contratos e sintéticos (CI Windows + Ubuntu)
```

## Regras

1. Só `windows/` executa PowerShell ou subprocessos. Há um teste que verifica isso.
2. `shields/` devolve `Alert` e não notifica. `notify/` e `ui/` só leem o `AlertStore`.
3. Nunca existe o veredito "seguro" (`contracts/verdict.md`).
4. O programa observa e avisa. Não desativa o Defender, o firewall ou o SmartScreen, não cria exclusões e não altera o sistema.
5. Referência: Windows 11 e 8 GB de RAM. Valor que não pode ser medido aparece como N/D.

## Áreas (proposta de divisão, aguardando decisão do José)

| Pasta | Responsável | Revisor |
| --- | --- | --- |
| shields/, engine/ (regras) | ChatGPT | Claude |
| windows/, notify/, ui/, recovery/, cli, instalador | Claude | ChatGPT |
| core/, contracts/, tests/, docs/ | compartilhado | o outro agente |

Um bug crítico pode ser corrigido por qualquer um dos dois; o responsável pela área revisa.

## Próximas pastas (ainda não criadas)

- `service/`: agente em segundo plano único.
- `installer/`: instalador e checksums de release.
- `tests/hardware/`: roteiro manual para o Acer.

Elas só serão criadas quando houver código para colocar nelas.

## GUARD-INTEGRATED-02 (proposed increment)

`store/` extends the existing SQLite store without a schema migration. `service/agent.py` is a bounded foreground process; it records alerts before notifying, observes Sysmon, Windows health and redacted persistence snapshots, optionally document metadata. Start with `py -3 -m nitroguard.service.agent --cycles 12` or add `--game-mode` to defer noncritical notifications only. No native service, automatic startup or process blocking. `installer/` contains unsigned source build/install; `tests/hardware/README.md` describes pending tests. `python -m nitroguard.readiness` is the port of PR #13. No hardware claims.
