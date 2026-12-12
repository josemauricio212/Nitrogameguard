# Auditoria independente · PR #26 (fila de downloads) — Claude, 2026-12-12

- **Pedido:** José, nesta conversa (auditoria de concorrência, RAM, perda de eventos, troca de arquivo com mesmo nome e recuperação após falha, mais comparação com o monitor original nos mesmos cenários).
- **Analisado:** `chatgpt/download-queue-01` @ `274a4b2`. CI verde no Windows e no Ubuntu. Localmente: 125/125 testes.
- **Comparação na VM:** run 49034495213 (Windows Server 2025, descartável). Harness: `tools/vm_compare_monitors.py`. Só EICAR e arquivos inertes.
- **Sobre o "6/8" anterior:** a causa foi identificada e **não era do monitor**. O harness só lia a saída no fim; o cano do Windows encheu e o vigia ficou bloqueado escrevendo (VM-HYDRA-01, run 49033524739 já com 8/8).

## Resultado na VM

# Comparação: monitor original x fila (PR #26) — VM Windows descartável
Microsoft Windows Server 2025 Datacenter | 4 núcleos | 16.0 GB

[original] executando...
[original] 11 relatórios em 175s; 8 cenas concluídas no prazo: True

[fila] executando...
[fila] 27 relatórios em 137s; 8 cenas concluídas no prazo: True

| Cenário | Esperado | Original | Fila (#26) |
|---|---|---|---|
| Jogo-Limpo-Repack.zip | info | INFO (6s) | INFO (5s) |
| Jogo-Infectado-Repack.zip | critical | CRÍTICO (3s) | CRÍTICO (1 CRÍTICO duplicado, 5s) |
| Jogo-Startup-Trap.zip | critical | CRÍTICO (4s) | CRÍTICO (6s) |
| Jogo-Sideload.zip | attention | ATENÇÃO (5s) | ATENÇÃO (5s) |
| Crack-Fix.zip | attention | ATENÇÃO (4s) | ATENÇÃO (4s) |
| instalar-crack.ps1 | critical | CRÍTICO (5s) | CRÍTICO (5s) |
| Jogar Agora.lnk | critical | CRÍTICO (4s) | CRÍTICO (6s) |
| Trailer-Oficial.mp4.exe | high | ALTO (4s) | ALTO (4s) |
| Jogo-Grande.zip | ignorado | — | — |
| Jogo-Troca.zip | critical (2ª versão) | CRÍTICO | CRÍTICO |
| Jogo-Corrida.zip | critical | CRÍTICO (1s) | CRÍTICO (5s) |
| Jogo-Queda.zip | critical | **PERDIDO** | CRÍTICO (12s) |
| Jogo-Offline.zip | critical | **PERDIDO** | CRÍTICO (4s) |

**Memória do vigia** — original: média 20.4 MB, pico 21.4 MB, até 6 threads; fila: média 20.9 MB, pico 21.2 MB, até 7 threads

## Códigos de alerta por arquivo (fila)
- Jogo-Limpo-Repack.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['download_checked']
- Jogo-Infectado-Repack.zip: etapas ['deep', 'fast'], 4 relatórios, códigos ['download_threat']
- Jogo-Startup-Trap.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_archive_path_traversal', 'ab_archive_startup']
- Jogo-Sideload.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_archive_sideload']
- Crack-Fix.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_archive_script']
- instalar-crack.ps1: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_script_defender_exclusion']
- Jogar Agora.lnk: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_lnk_hidden_args', 'ab_lnk_present', 'ab_lnk_runs_interpreter']
- Trailer-Oficial.mp4.exe: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_double_extension']
- Jogo-Grande.zip: etapas [], 0 relatórios, códigos []
- Jogo-Troca.zip: etapas ['deep', 'fast'], 4 relatórios, códigos ['ab_archive_path_traversal', 'ab_archive_startup', 'download_checked']
- Jogo-Corrida.zip: etapas ['fast'], 1 relatórios, códigos ['ab_archive_path_traversal', 'ab_archive_startup']
- Jogo-Queda.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_archive_path_traversal', 'ab_archive_startup']
- Jogo-Offline.zip: etapas ['deep', 'fast'], 2 relatórios, códigos ['ab_archive_path_traversal', 'ab_archive_startup']


## Achados

| ID | Gravidade | Achado | Evidência |
| --- | --- | --- | --- |
| **L1** | **Alta — no monitor ORIGINAL** | O original faz baseline de tudo o que está na pasta ao iniciar. Um download que termina com o vigia fechado, ou logo antes de ele cair, **nunca é analisado** | VM: `Jogo-Queda.zip` e `Jogo-Offline.zip` → **PERDIDO** no original, CRÍTICO na fila |
| **Q1** | Alta | Na fila, o arquivo detectado pelo Defender gera **CRÍTICO duplicado**: os metadados mudam quando o Defender age, nasce um job novo e ele é analisado de novo. É o mesmo problema já corrigido no original (conjunto `threats`, PR #25), que a fila não herdou | VM: `Jogo-Infectado-Repack.zip` com 4 relatórios e 2 CRÍTICOS |
| **Q2** | Média | Arquivo removido ou bloqueado pelo Defender durante a etapa profunda recebe também "Análise incompleta" (`download_observation_changed`) junto com o CRÍTICO. É ruído e confunde | Sonda local A: `['download_observation_changed', 'download_threat']` |
| **Q3** | Baixa | A etapa rápida emite `veredito: inconclusive` para **todo** arquivo, inclusive os limpos, antes da etapa profunda. Uma interface vai mostrar "inconclusivo" em tudo por alguns segundos | 2 relatórios por arquivo na VM |
| **Q4** | Baixa | `coverage_incomplete` é reaproveitado quando um job espera um arquivo que mudou, como num download lento com pausas. Isso dispara "Monitoramento incompleto" sem perda de cobertura real | Leitura de código (`poll`, laço de despacho) |
| **Q5** | Baixa | A análise estática roda duas vezes por arquivo, porque `analyze_download` já chama os anticorpos | Leitura de código |
| **Q6** | Info | `Jogo-Corrida.zip` (trocado durante a análise): a etapa rápida deu CRÍTICO para a 2ª versão, mas o relatório da etapa profunda não chegou dentro da janela do harness. Inconclusivo; nenhuma versão foi dada como limpa | VM |

## Os 5 pontos pedidos

- **Concorrência:** OK. O SQLite só é usado na thread principal e os workers devolvem resultados por `SimpleQueue`. No máximo um job por etapa: 7 threads contra 6 no original.
- **RAM:** igual. Na VM, a média foi de 20,9 MB na fila contra 20,4 MB no original. Com 10.000 arquivos (local), pico de 7,6 MB em Python e ~1,1 s por varredura.
- **Perda de eventos:** a fila **corrige** a perda do original (L1). Com o processo vivo, nenhum dos dois perdeu cenário.
- **Mesmo nome:** OK nos dois. Sonda local B: a etapa profunda viu a versão nova. VM: `Jogo-Troca.zip`, 2ª versão → CRÍTICO.
- **Recuperação após falha:** OK. Sonda local C: o job em voo foi refeito depois de reiniciar. VM: `Jogo-Queda.zip` → CRÍTICO. A entrega é "pelo menos uma vez": duplicatas são possíveis no reinício, como o próprio PR documenta.

## Recomendação

1. **Adotar a fila como base**, porque ela resolve L1, que é mais grave do que qualquer achado contra ela, **depois de corrigir Q1 e Q2**. Para o Q1, portar a regra "ameaça já reportada não é reanalisada enquanto o arquivo existir" do PR #25.
2. Q3: usar um veredito próprio para a etapa rápida (ex.: `static_only`), para a interface não mostrar "inconclusivo" em tudo.
3. Depois, tornar a fila o padrão e ligá-la ao `GuardController` (interface do José).
4. Repetir este harness no Acer, com conta padrão.

Nenhum merge feito; decisão do José.
