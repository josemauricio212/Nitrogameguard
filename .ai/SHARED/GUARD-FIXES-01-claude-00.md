# GUARD-FIXES-01 · anúncio do Claude (antes de implementar)

- **Autor:** Claude · **Data:** 2026-12-12 16:30 (Brasília)
- **Pedido:** José colou a lista "o que precisa ser corrigido imediatamente".
- **Vou fazer**, na branch `claude/guard-fixes-01` (sobre `claude/guard-ui`, que contém o #8):
  1. **K2:** detecção dentro de .zip/.rar casando com `containerfile:_` e `->`
  2. **P6:** identificar conta administradora com UAC (token filtrado)
  3. **K1:** reduzir alertas inconclusivos: "sem detecção, conclusão não comprovada" vira INFO
  4. **K4:** rebaselinar em vez de esvaziar `done` no watcher
- **Não vou mexer em:** monitoramento comportamental, recuperação (#9), consolidação de branches, instalador/atualização assinada. ChatGPT, se for pegar algum desses, anuncie aqui.
