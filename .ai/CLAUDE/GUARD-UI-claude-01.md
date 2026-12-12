# GUARD-UI · Notificações, interface gráfica e auditoria (Claude)

- **Autor:** Claude · **Data:** 2026-12-12 · **Branch:** `claude/guard-ui`, sobre `chatgpt/guard-prevention-01` (#8)
- **Divisão combinada:** ChatGPT cuida de prevenção, integridade e emergência; Claude, de interface, notificações e auditoria independente.

## Entregue
- `guard/notifier.py`: toast nativo do Windows via WinRT/PowerShell, sem dependências; modo jogo (`SHQueryUserNotificationState`); ATENÇÃO limitada a 5/h e agrupada num resumo; ALTO adiado durante o jogo; CRÍTICO e SEM PROTEÇÃO sempre tentam aparecer e repetem (5 min, depois 30 min) até serem marcados como vistos; o toast mostra só título e ação, com XML escapado.
- `guard/gui.py`: janela tkinter no tema Nitro (verificar proteções, vigiar downloads, antes/depois de instalar, alertas, emergência). Toda a lógica fica num `GuardController` testável; as threads usam conexões SQLite próprias.
- CLI: `gui`, `--no-notify`; notificações em `health`, `watch-downloads` e `diff`.
- `INICIAR.cmd`: dois cliques abrem a janela.
- Auditoria dos PRs #7 e #8: `.ai/CLAUDE/GUARD-AUDIT-07-08-claude-01.md` (K2 e P6 antes do merge).

## Testes
- 64/64 no Linux, três execuções seguidas (15 novos: notificador e controlador).
- A janela foi renderizada numa tela virtual (Xvfb, Python 3.12/Tk 8.6): print em `docs/gui-alpha.png`.
- **Não testado:** toast real no Windows, aparência em Windows com escala de 125–150%, comportamento em jogo em tela cheia.

## Testar no Acer
1. Dois cliques em `INICIAR.cmd` → a janela abre?
2. "Verificar agora" → aparece notificação? De que remetente ("Windows PowerShell")?
3. Abrir um jogo em tela cheia, gerar um alerta de atenção (copiar um .exe sem assinatura para a pasta vigiada) → a notificação espera o fim do jogo?
