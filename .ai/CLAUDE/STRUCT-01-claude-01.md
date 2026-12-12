# STRUCT-01 · Reorganização (Claude, 2026-12-12)

- **Pedido:** José, nesta conversa ("Implementar" a estrutura proposta). **Branch:** `claude/structure-01`, sobre #12. **Anúncio:** `SHARED/STRUCT-01-claude-00.md`.
- **Mudança de comportamento:** nenhuma. Arquivos movidos com `git mv` (o histórico é mantido) e imports reescritos para caminhos absolutos.

| Antes (`guard/`) | Depois (`nitroguard/`) |
| --- | --- |
| alerts | core/alerts |
| windows, health | windows/powershell, windows/health |
| engine | engine/scan |
| downloads, installdiff, account, behavior, network, integrity, monitor, prevention, lab | shields/downloads, install, accounts, behavior, network, integrity, monitor, prevention, lab |
| quarantine | recovery/quarantine |
| notifier, gui | notify/notifier, ui/gui |
| \_\_main\_\_ | cli (+ `nitroguard/__main__.py`) |

- **Compatibilidade:** `python -m guard` continua funcionando. O CI roda os dois.
- **Novo:** `contracts/alert.schema.json`, `contracts/verdict.md`, `docs/ARCHITECTURE.md`. Em `tests/test_contracts.py`: o campo `Alert` bate com o schema, os níveis batem, e só `windows/` usa subprocess.
- **Testes:** 78/78 no Linux (75 anteriores + 3 de contrato). `python -m nitroguard lab` e `python -m guard lab` OK. A interface gráfica não foi aberta nesta mudança; o import foi verificado.
- **Impacto:** #9 e #10 precisam ser portados para os novos caminhos se forem aprovados. Usar a tabela acima.
