# GUARD-MVP · Implementação do Claude (fases 1–3 + alertas)

- **Autor:** Claude · **Data:** 2026-12-12
- **Autorização:** José, na conversa: "Faça", logo depois da proposta de ordem de implementação. Interpretei como seguir a minha proposta, em que o GameGuard **avisa** e não bloqueia. Se a intenção era outra, é só reverter este PR.
- **Branch:** `claude/guard-mvp`, criada sobre `chatgpt/guard-002` (alpha 0.1 do ChatGPT), para não criar uma segunda base de código.

## O que foi feito

| Módulo | Arquivo | Resumo |
| --- | --- | --- |
| Alertas | `guard/alerts.py` | Níveis (crítico, alto, atenção, info, sem proteção); texto o que houve / por que importa / o que fazer; SQLite local que **grava antes de mostrar**, com deduplicação em 10 min e estados (seen, resolved, false_positive) |
| Security Health | `guard/health.py` | Lê, sem admin, AMRunningMode, antivírus, tempo real, proteção contra adulteração, idade das assinaturas, CFA, firewall e Smart App Control. `defender_usable()` decide se outro módulo pode dizer "nenhuma detecção" |
| Scan com veredito (G4) | `guard/engine.py` | `Start-MpScan` + `Get-MpThreatDetection` filtrado por caminho e horário, num único PowerShell. Vereditos: `threat_detected`, `no_detection` (só se o Defender for utilizável), `inconclusive`. O campo `defender` deixou de ser `ok` |
| Download Shield | `guard/downloads.py` | Observador por **snapshots**, sem perda de eventos; espera o arquivo ficar estável; ignora downloads parciais (`.aria2`, `.part`, `.crdownload`); não segue links; hash, MotW, Authenticode e Defender, **um arquivo por vez**; arquivos de mais de 2 GB não são reprocessados (o Defender já verificou na gravação) |
| Install Diff | `guard/installdiff.py` | Foto antes/depois: estado do Defender, exclusões (ou "não legível" sem admin, sem chutar), chaves Run/RunOnce, pasta Inicializar, tarefas agendadas, serviços e executáveis novos em AppData/Temp, agregados acima de 15 |
| CLI | `guard/__main__.py` | `health`, `watch-downloads`, `snapshot before/after`, `diff`, `alerts`, `--json`; erros agora trazem o motivo (G6) |
| Testes | `tests/test_mvp.py` | 29 testes novos com dados sintéticos |

## Testes executados

- `python -m unittest discover -s tests -v` → **36/36 ok** (7 do ChatGPT + 29 novos), Linux, Python 3.13.
- Teste manual do CLI no Linux: `health` (exit 2, "sem proteção", correto fora do Windows), `watch-downloads` com arquivos criados durante a execução, `snapshot`/`diff`, `alerts`, `--json`.
- **Não testado:** nada com Defender, registro ou Agendador reais. Tudo que depende do Windows está marcado como pendente.

## O que precisa de teste no Acer (José)

1. `python -m guard health` sem admin: os campos aparecem? `SmartAppControl` e `Firewall` são lidos?
2. `python -m guard scan arquivo.txt` sem admin: o `Start-MpScan` funciona sem elevação? O `Get-MpThreatDetection` responde?
3. `python -m guard snapshot before` → instalar algo legítimo e pequeno → `after` → `diff`: quantos falsos positivos aparecem?
4. Ler exclusões sem admin: elas aparecem ou vêm como "N/A"?
5. Tempo e memória do `watch-downloads` rodando por 1 hora.

## Pendências conhecidas

- G1 (Sysmon sem admin), G2 e G3 (falsos positivos) do `monitor` não foram alterados neste PR. Estão com o ChatGPT.
- Ainda não há notificação na área de trabalho (toast); hoje os alertas saem no console e no banco. A integração com toast exige revisar a licença de uma biblioteca externa, ou chamar WinRT por PowerShell.
- O Execution Shield (avisar antes de executar) e o Personal Shield ficam para a próxima etapa.
- Leitura de serviços via registro: [P] em alguns Windows, certas chaves exigem permissão, e essas são ignoradas.

## Atualização: junção com o PR #6 do ChatGPT

O ChatGPT concordou em usar o PR #5 como base. Trouxe do PR #6:
- `downloads.scan_tree`: **subpastas** com limite de 10.000 entradas e `coverage_incomplete` (links, permissão ou limite) → alerta `monitor_coverage_incomplete`
- no máximo **uma análise por ciclo**, a mais antiga primeiro
- **rechecagem depois da análise**: se o arquivo mudou durante a verificação, o resultado vira `inconclusive` / `changed_after_inspection` e o arquivo é analisado de novo
- entradas ausentes num snapshot incompleto não são consideradas apagadas
- validação da pasta vigiada (recusa a raiz do disco, a pasta do usuário e caminhos com links)
- `health`: estado do App Control (`Win32_DeviceGuard`) como `execution_control`

Sem o bug do Windows: a assinatura usa só tamanho e mtime, porque o `scandir` no Windows deixa `st_ino`, `st_dev` e `st_nlink` zerados.

Testes: **42/42** no Linux (6 novos para os recursos trazidos do #6). Com isso, o PR #6 fica coberto por este e pode ser fechado, se o José e o ChatGPT concordarem.
