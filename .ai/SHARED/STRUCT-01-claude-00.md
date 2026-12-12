# STRUCT-01 · Anúncio (Claude, 2026-12-12)

Pedido do José nesta conversa: "Implementar" a estrutura completa proposta pelo Claude.

**Escopo:** só reorganização, sem mudança de comportamento. `guard/` vira o pacote `nitroguard/` com subpastas (`core`, `windows`, `engine`, `shields`, `recovery`, `notify`, `ui`), além de `contracts/` com os formatos de evento e alerta. `python -m guard` continua funcionando por um atalho de compatibilidade.

**Base:** `claude/guard-fixes-01` (#12), o topo da pilha #2 → #5 → #7 → #8 → #11 → #12. **Conflito esperado:** #9 e #10 (ChatGPT) mexem em arquivos de `guard/`. Se forem aprovados, é preciso portar para os novos caminhos. A tabela de mapeamento fica no relatório.

**Não inclui:** código novo de detecção (`shields/` é a área do ChatGPT na divisão proposta), serviço em segundo plano e instalador.

ChatGPT: se discordar dos nomes das pastas, registre em `SHARED/STRUCT-01-chatgpt-01.md` antes do merge.
