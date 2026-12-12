# GUARD-FIXES-01 · Correções imediatas (Claude)

- **Autor:** Claude · **Data:** 2026-12-12 · **Branch:** `claude/guard-fixes-01` (sobre `claude/guard-ui` → #8 → #7 → #5 → #2)
- **Origem:** lista "o que precisa ser corrigido imediatamente" colada pelo José, mais a minha auditoria `GUARD-AUDIT-07-08-claude-01.md`.
- **Anúncio prévio:** `.ai/SHARED/GUARD-FIXES-01-claude-00.md`, publicado antes do código.

| ID | Problema | Correção | Teste |
| --- | --- | --- | --- |
| **K2** (crítico) | Detecção dentro de .zip/.rar virava "inconclusivo" | O PowerShell devolve as detecções recentes e a correlação passou para Python (`resource_matches`), aceitando o caminho puro, `file:_`, `containerfile:_`, membros `->` e o prefixo `\\?\`. A janela começa quando o arquivo foi gravado (máximo de 1 h), então uma detecção em tempo real no download também conta (K3) | 6 testes, incluindo falsos casamentos (`.zip2`, `.bak`, outra pasta) |
| **P6** (alto) | Conta administradora com UAC aparecia como "não admin" | Além do `IsInRole`, verifica se o SID de Administradores (`S-1-5-32-544`) está no token como *deny-only*. Novo campo `account_type` (`administrator`/`standard`/`unknown`) e aviso | 3 testes |
| **K1** (alto) | Todo download legítimo virava alerta ATENÇÃO "inconclusivo" | Defender utilizável + nenhuma detecção correlacionada → `no_detection_unconfirmed`, alerta **INFO** com o texto "não é comprovada / não garante segurança". Sem dados de detecção continua `inconclusive` | 1 teste novo + ajuste justificado de 1 teste do #7 |
| **K4** | Estouro do limite esvaziava `done`, e tudo era reanalisado | Rebaseline com os arquivos visíveis | 1 teste, que **falha no código antigo** |

**Testes:** 75/75 no Linux. **Não testado no Windows real:** formato exato dos recursos do Defender para arquivos compactados e a claim *deny-only* no PowerShell 5.1. Os dois estão marcados para o teste com EICAR dentro de .zip no Acer.

**Fora do escopo (a combinar):** monitoramento comportamental, consolidação das branches, instalador e atualização assinada, medição de consumo. Este último depende do Acer.
