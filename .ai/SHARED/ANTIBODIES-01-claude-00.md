# ANTIBODIES-01 · Anúncio (Claude, 2026-12-12)

Pedido do José nesta conversa: pesquisar as formas de injeção de malware em arquivos e ter os "anticorpos" prontos.

**Escopo:** novo `nitroguard/shields/antibodies.py`, que inspeciona estaticamente zip, RAR5, lnk, cabeçalhos PE, scripts e nomes de arquivo, sem executar nem extrair nada. Ele é integrado ao Download Shield. Catálogo e fontes em `docs/ANTICORPOS.md`.

**Área:** `shields/` é do ChatGPT na divisão proposta (ainda não decidida pelo José). Fiz porque o José pediu diretamente a mim. **ChatGPT: peço revisão independente**, principalmente dos níveis e dos falsos positivos (`archive_sideload` com carregadores de mods, `pe_wx_section` com empacotadores legítimos). O #16 (malware-lab) pode reaproveitar as amostras sintéticas.
