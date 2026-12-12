# Aceitação na VM · INTEGRATION-ALPHA-01 / PR #29 (Claude, 2026-12-12)

- **Pedido:** José, nesta conversa ("Sim": rodar as duas simulações da VM sobre o código do #29 antes do merge).
- **Código:** `chatgpt/integration-alpha-01` @ `16064bd` + workflow que roda `tools/vm_hydra_sim.py` e `tools/vm_compare_monitors.py`. Run **49036426561**, Windows Server 2025, descartável, só EICAR e arquivos inertes.
- **Local:** 199/199 testes. CI do #29: Windows e Ubuntu verdes.

## Veredito: nada se perdeu na integração

Os resultados são **idênticos** aos das branches de origem (VM-HYDRA-01 run 49033524739; auditoria do #26 run 49035144960).

### Simulação Hydra (monitor padrão)


| Cena | Arquivo | Esperado | O que o NitroGameGuard disse |
|---|---|---|---|
| 1 | Jogo-Limpo-Repack.zip | nenhum alerta grave | **INFO: Sem detecção do Defender** (veredito: no_detection_unconfirmed) |
| 2 | Jogo-Infectado-Repack.zip | CRÍTICO: ameaça (Defender) | **CRÍTICO: Ameaça detectada em download** (veredito: threat_detected) |
| 3 | Jogo-Startup-Trap.zip | CRÍTICO: fuga de caminho | **CRÍTICO: Compactado tenta gravar fora da pasta; CRÍTICO: Compactado mira a pasta Inicializar** (veredito: no_detection_unconfirmed) |
| 4 | Jogo-Sideload.zip | ATENÇÃO: sideloading | **ATENÇÃO: Possível DLL sideloading** (veredito: no_detection_unconfirmed) |
| 5 | Crack-Fix.zip | ATENÇÃO (script no zip); CRÍTICO quando o .ps1 é baixado solto | **ATENÇÃO: Script dentro do compactado** (veredito: no_detection_unconfirmed) |
| 6 | instalar-crack.ps1 | CRÍTICO | **CRÍTICO: Script cria exclusão no Defender** (veredito: no_detection_unconfirmed) |
| 7 | Jogar Agora.lnk | CRÍTICO | **CRÍTICO: Atalho com comando escondido; ALTO: Atalho executa comandos; ATENÇÃO: Atalho baixado da internet** (veredito: no_detection_unconfirmed) |
| 8 | Trailer-Oficial.mp4.exe | ALTO: extensão disfarçada | **ALTO: Extensão disfarçada** (veredito: no_detection_unconfirmed) |
| 9 | Jogo-Grande.zip (incompleto) | ignorado até terminar | **ignorado (correto)** |

**Consumo do vigia** (111 s, 49 amostras): memória média 21.1 MB, pico 21.4 MB (0.26% de 8 GB); CPU média 0.2% de um núcleo.

## 10. Instalação de um jogo que se instala para iniciar com o Windows
[ 121.6s] foto 'antes': código 0
verificação do 'instalador': run=notepad.exe helper=True
[ 122.3s] 'instalador' criou: chave Run, tarefa agendada e helper.exe em AppData
foto 'depois': código 0 
- ALTO: Programa novo na inicialização — GameUpdaterSim
- ALTO: Tarefa agendada nova — GameHelperSim
- ALTO: Executável novo em AppData — helper.exe

(chave, tarefa e helper removidos)

### Comparação original × fila

| Cenário | Esperado | Original | Fila (#26) |
|---|---|---|---|
| Jogo-Limpo-Repack.zip | info | INFO (4s) | INFO (5s) |
| Jogo-Infectado-Repack.zip | critical | CRÍTICO (5s) | CRÍTICO (1 CRÍTICO duplicado, 5s) |
| Jogo-Startup-Trap.zip | critical | CRÍTICO (4s) | CRÍTICO (5s) |
| Jogo-Sideload.zip | attention | ATENÇÃO (5s) | ATENÇÃO (4s) |
| Crack-Fix.zip | attention | ATENÇÃO (5s) | ATENÇÃO (6s) |
| instalar-crack.ps1 | critical | CRÍTICO (5s) | CRÍTICO (5s) |
| Jogar Agora.lnk | critical | CRÍTICO (5s) | CRÍTICO (5s) |
| Trailer-Oficial.mp4.exe | high | ALTO (5s) | ALTO (6s) |
| Jogo-Grande.zip | ignorado | — | — |
| Jogo-Troca.zip | critical (2ª versão) | CRÍTICO | CRÍTICO |
| Jogo-Corrida.zip | critical | CRÍTICO (4s) | CRÍTICO (2s) |
| Jogo-Queda.zip | critical | **PERDIDO** | CRÍTICO (12s) |
| Jogo-Offline.zip | critical | **PERDIDO** | CRÍTICO (4s) |

**Memória do vigia** — original: média 19.7 MB, pico 20.2 MB, até 5 threads; fila: média 20.8 MB, pico 21.3 MB, até 7 threads

## Pendências que continuam valendo (não bloqueiam este merge, porque estão desligadas ou bloqueadas no #29)

- **Q1/Q2:** a fila ainda duplica o CRÍTICO quando o Defender age no arquivo (confirmado de novo nesta run). A fila é opt-in.
- **L1:** o monitor padrão perde os downloads concluídos com ele fechado. A correção é tornar a fila o padrão depois do Q1/Q2.
- **R1–R4:** backup e restauração bloqueados na CLI.
- **F1/F2:** limite de 64 MiB e `is_reserved()` no FileRepair.
- **Organização:** `readiness.py` e `response.py` soltos na raiz do pacote.
- **Interface:** é do José; o dashboard do #29 é proposta.
- Teste no Acer real com conta padrão.

Nenhum merge feito; decisão do José.
