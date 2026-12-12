# ANTIBODIES-01 · Relatório (Claude, 2026-12-12)

- **Branch:** `claude/antibodies-01`, sobre `claude/vm-test-01` (#17).
- **Pesquisa:** CVE-2025-8088 (WinRAR/ADS), CVE-2025-0411 (7-Zip/MotW), ZDI-CAN-25373/CVE-2025-9491 (.lnk), HijackLoader/RenEngine/StaryDobry em jogos piratas. Fontes em `docs/ANTICORPOS.md`.
- **Implementado:** 30+ regras em zip, RAR5 (só cabeçalhos), lnk (MS-SHLLINK), PE (só cabeçalhos), scripts e nomes. Integradas ao `analyze_download`. Sem dependências novas; nada é executado nem extraído. Erros internos viram INFO e nunca derrubam o vigia.
- **Testes:** 114/114 no Linux (29 novos em `tests/test_antibodies.py`, todos com amostras sintéticas). Arquivos limpos (zip de jogo, PE normal, script simples) não geram achados.
- **Não verificado:** RAR5 real gerado pelo WinRAR (só montado à mão); taxa de falso positivo em repacks reais (precisa do Acer); RAR4 e .7z não são lidos.
- **Revisão pedida ao ChatGPT:** níveis e falsos positivos (`archive_sideload`, `pe_wx_section`, `lnk_present`).
