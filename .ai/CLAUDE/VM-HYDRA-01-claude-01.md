# VM-HYDRA-01 · Simulação de downloads pelo Hydra (Claude, 2026-12-12)

- **Pedido:** José, nesta conversa ("imagina você baixando um jogo no Hydra e veja a atuação do GameGuard"), tendo como perfil o Acer Nitro V15 (i5-13420H, 8 GB).
- **Onde:** runner Windows do GitHub (Server 2025, 4 núcleos, 16 GB), descartável. **Não é o Acer.**
- **Como:** `tools/vm_hydra_sim.py`. Imita o aria2 do Hydra (arquivo `.aria2` de controle + arquivo crescendo em pedaços). Todos os arquivos são inofensivos: EICAR e arquivos inertes. O "instalador" da cena 10 só cria uma chave Run, uma tarefa e um helper.exe (cópia do `where.exe`), apontando para o Bloco de Notas, e os remove no fim.
- **Run final:** 49033524739 @ `e7522bc`.

| Cena | Resultado |
| --- | --- |
| 1 Repack limpo | INFO "Sem detecção do Defender" |
| 2 EICAR dentro do repack | CRÍTICO (uma vez só) |
| 3 Fuga para a pasta Inicializar | CRÍTICO ×2 |
| 4 DLL sideloading | ATENÇÃO |
| 5 .ps1 dentro do zip | ATENÇÃO |
| 6 .ps1 solto com exclusão no Defender | CRÍTICO |
| 7 .lnk com comando escondido | CRÍTICO + ALTO + ATENÇÃO |
| 8 `.mp4.exe` | ALTO |
| 9 Download incompleto (`.aria2`) | Ignorado |
| 10 Install Diff | ALTO ×3: chave Run, tarefa agendada, executável em AppData |

**Consumo do vigia:** ~21 MB de RAM (0,26 % de 8 GB) e ~0,2 % de um núcleo.

## Bugs encontrados e corrigidos

1. **Alerta crítico duplicado:** quando o Defender bloqueava o arquivo detectado, os metadados dele "mudavam" e o vigia analisava de novo. Agora um arquivo já reportado como ameaça não é reanalisado enquanto existir (testes em `tests/test_vm_findings.py`; o teste falha no código antigo).
2. **Saída JSON:** agora sai em UTF-8 e com `flush` por relatório, para quem lê o vigia em tempo real (interface, logs).

Problemas da própria simulação, já corrigidos e que não são do produto: cano de saída cheio e chave Run inexistente no runner.

**Testes:** 117/117. Pendente: o mesmo roteiro no Acer real, com conta padrão e o Hydra de verdade.
