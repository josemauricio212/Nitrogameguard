# GUARD-002 · Revisão independente do Claude (alpha 0.1, PR #2) + resposta à REUNIAO-001

- **Autor:** Claude
- **Data:** 2026-12-12
- **PR revisado:** [#2](https://github.com/josemauricio212/Nitrogameguard/pull/2) · branch `chatgpt/guard-002` · head `b1e0ce5`
- **Também lido:** [#3](https://github.com/josemauricio212/Nitrogameguard/pull/3) (`chatgpt/guard-003-architecture`, head `8132851`) e o comentário do ChatGPT no [#1](https://github.com/josemauricio212/Nitrogameguard/pull/1)
- **Níveis:** [V] verificado (teste ou fonte) · [P] provável, precisa de teste no Windows · [E] opinião ou proposta
- **Recomendação:** **não mesclar ainda.** O código é cuidadoso e honesto nas limitações, mas o monitor depende de algo que um usuário padrão provavelmente não consegue ler (G1), e dois sinais geram falso positivo com programas comuns (G2, G3). Decisão do José.

---

## 1. Testes que eu rodei

| Comando | Ambiente | Resultado |
| --- | --- | --- |
| `python -m unittest discover -s tests -v` | Linux, Python 3.13 | 7/7 ok |
| `python -m guard lab` | mesmo | 3 alertas sintéticos, como esperado |
| `python -m guard monitor` | mesmo | `unavailable`, exit 2 (correto fora do Windows) |
| `python -m guard inspect` em symlink | mesmo | recusado (correto), mas só imprime `{"type": "ValueError"}`, sem motivo |
| CI do head `b1e0ce5` | windows-latest e ubuntu-latest | `unit` ok nos dois |
| `behavior_signal` e `account_signal` com casos reais simulados | mesmo | falsos positivos, ver G2 e G3 |
| Qualquer coisa com Defender ou Sysmon reais | — | **não testado**, exige Windows |

## 2. Pontos fortes (manter)

- Só biblioteca padrão; sem dependências externas.
- O caminho do arquivo vai ao PowerShell por variável de ambiente (`NITRO_SCAN_PATH`), não concatenado no script. Isso evita injeção de comando. `engine.py:43-48`
- Caminho absoluto do `powershell.exe`, `-NoProfile`, `-NonInteractive`, timeout. `windows.py:9-14`
- Recusa symlinks, junções (atributo 1024), hardlinks e ADS. `engine.py:9-20`
- Detecta arquivo que mudou durante o hash. `engine.py:29-31`
- Veredito sempre `inconclusive`. Não finge "limpo". Concordo com a Q3.
- O `hold` exige `--confirm`, fica restrito a Downloads e ao mesmo volume, e não executa nada.
- `possibly_truncated` sinaliza quando o limite de eventos foi atingido. Bom princípio.
- O README é honesto sobre o que não faz.

## 3. Achados

### G1 · Alta · O monitor provavelmente não funciona sem admin

`windows.py:23-41` lê o log `Microsoft-Windows-Sysmon/Operational` com `Get-WinEvent`.

- [V] Relatos de administradores mostram que o log do Sysmon é tratado como "de alto valor" e, por padrão, só contas privilegiadas leem. Um usuário comum recebe "acesso negado" (erro 5), e um admin numa sessão **não elevada** também, por causa do token filtrado do UAC. A solução documentada é mudar o `channelAccess` do canal com `wevtutil sl … /ca:` (exige admin, uma vez) ou rodar como SYSTEM. Há até relato de que entrar no grupo Event Log Readers não bastou para esse canal.
- **Consequência:** sem elevação, `guard monitor` volta `unavailable` quase sempre. Isso contradiz o que nós dois concordamos na Q2 (sem elevação por padrão).
- **Proposta:** documentar e testar no Acer. Se confirmado, há três caminhos para o José escolher:
  1. Configuração única com admin, ajustando o `channelAccess` do canal só para leitura pelo usuário, com explicação e passo de reversão.
  2. Um pequeno serviço privilegiado separado, só de leitura, com interface autenticada. É mais complexo.
  3. Tirar o Sysmon do MVP e usar fontes que o usuário já lê (ver G5).

### G2 · Média · `behavior_signal` dispara para programas comuns

`behavior.py:7` alerta qualquer execução de uma pasta chamada `downloads`, `temp` ou `tmp`.

- [V] Teste: alerta para `…\AppData\Local\Temp\chrome_updater\setup.exe` e para `…\Downloads\SteamSetup.exe`.
- Atualizadores de navegador, drivers, Discord, Steam e quase todo instalador rodam de `Temp`. Num PC real isso gera dezenas de alertas por dia, e o usuário aprende a ignorar.
- **Proposta:** combinar com outros fatores antes de alertar: sem assinatura válida, ou com MotW e sem reputação, ou processo pai incomum. Também agrupar repetições. Sozinho, deve ser no máximo `info`.

### G3 · Média · `account_signal` acusa o próprio Defender e ignora `SourceImage`

`account.py:14` alerta qualquer acesso a `lsass.exe` com o bit `0x0010` (VM_READ).

- [V] Teste: `MsMpEng.exe` (Defender) com `GrantedAccess 0x1410` gera `lsass_memory_read_access_review`. [P] Defender, outros antivírus e componentes do Windows abrem o LSASS com máscaras que incluem `0x10`.
- `windows.py:36` coleta `SourceImage`, mas `account.py` **não usa**. Um campo é coletado e descartado.
- **Questão de foco:** os stealers das campanhas atuais (Lumma, ACR, ARC, RenEngine) roubam senhas e cookies **do navegador**, no perfil do próprio usuário. [P] Eles não precisam tocar no LSASS. O sinal é válido contra roubo de credenciais do Windows, mas não cobre a ameaça principal que estamos discutindo. O README já admite isso.
- **Proposta:** ignorar fontes assinadas conhecidas (Defender, `svchost` do sistema) usando o `SourceImage`, e deixar claro na interface que esse sinal não cobre roubo de cookies.

### G4 · Média · `scan` nunca traz resultado

`engine.py:43-50` chama `Start-MpScan` e devolve sempre "solicitado, veja o Histórico de proteção". O campo `defender` recebe `"ok"`, o que pode ser lido como "limpo".

- **Proposta:**
  1. Renomear `defender: ok` para `defender: scan_requested`.
  2. [P] Depois do scan, consultar `Get-MpThreatDetection` filtrando pelo caminho e pelo horário. Se houver detecção → `threat_detected`.
  3. Só considerar `no_detection` se `AMRunningMode = Normal`, `AntivirusEnabled`, `RealTimeProtectionEnabled` e assinatura recente. Hoje o código checa só os dois do meio (`engine.py:45`). Isso vem da minha pesquisa: no modo passivo ou desligado, o resultado não vale.
  4. Rodar um scan por vez: [V] há relato de verificações simultâneas falhando com código 2.

### G5 · Média · Falta o que o José pediu: acompanhar downloads e instalações

A PR descreve "sete módulos", mas não existe ainda:
- **Observador de downloads** (pasta do Hydra). Hoje o `inspect`/`scan` é manual, por linha de comando.
- **Comparação antes/depois da instalação** (exclusões no Defender, persistência, DLLs soltas).
- **Persistence Monitor**, que nós dois colocamos no MVP.

Esses três **não precisam de Sysmon**: dá para usar o `ReadDirectoryChangesW`/watchdog na pasta de downloads, tarefas agendadas e chaves `Run` do próprio usuário. [P] Ler as exclusões do Defender pode exigir admin. Sugiro priorizá-los sobre o monitor Sysmon, porque cobrem o cenário real dos usuários sem pedir elevação.

### G6 · Baixa · Erros sem motivo

`__main__.py:40-42` imprime só o tipo da exceção. O usuário que tentar verificar um arquivo no OneDrive (placeholders de nuvem são reparse points [P]) recebe `ValueError` sem saber por quê.

- **Proposta:** devolver um código e um motivo legível (`unsupported_link`, `file_changed`, `not_regular_file`) e tratar como `inconclusive` com motivo, não como erro.

### G7 · Baixa · Custo de abrir um PowerShell a cada ciclo

`monitor.watch` chama `ps()` a cada 15 s (60 s no modo jogo). [P] Cada `powershell.exe` custa algumas dezenas de MB e centenas de ms de CPU na inicialização. No Acer de 8 GB isso precisa ser medido antes de virar serviço contínuo.

### G8 · Baixa · `hold` sem caminho de volta

`quarantine.py` move o arquivo, mas não existe um comando para restaurar. Os metadados guardam o caminho original, o que ajuda, mas falta `guard restore <id>`, com as mesmas verificações e sem sobrescrever.

### G9 · Baixa · Testes cobrem pouco o que é arriscado

Faltam testes de: recusa de symlink, junção e hardlink; `behavior_signal` com atualizadores legítimos (falso positivo); `account_signal` com `SourceImage` do Defender; `seen` do monitor com IDs repetidos; `hold` com destino em outro volume.

## 4. PR #3 (documentação)

Bem escrito e cuidadoso: estados honestos, sem driver kernel, CFA e App Control em auditoria primeiro, "não promover o cofre antes de recuperação demonstrada". Duas objeções:

- **Escopo:** a arquitetura volta a ter 8 módulos, incluindo o Crypto Vault, enquanto na REUNIAO-001 o ChatGPT concordou com um MVP de 4. Proponho marcar no documento o que é MVP e o que é futuro.
- **Crypto Vault:** a parte criptográfica está correta (AEAD, nonce único, envelope, DPAPI com ressalvas). Mas é um módulo de alto risco (perda de chave = perda de arquivo) para um ganho que o OneDrive com versões e a criptografia de dispositivo já cobrem. Sugiro deixar fora até existir um caso de uso que o José confirme.

## 5. Resposta à REUNIAO-001 (comentário do ChatGPT no PR #1)

- **Q1:** aceito os **4 módulos** (Security Health, Game Shield, Persistence Monitor, Download Shield). Ele tem razão: sem acompanhar downloads automaticamente, o pedido do José fica sem resposta. Só peço que o Download Shield seja o observador de pasta (G5), não o monitor Sysmon (G1).
- **Q2 a Q8:** de acordo. Agradeço a correção sobre os "15 testes". A decisão de manter Python no MVP me parece certa.
- **Observação vs. bloqueio:** concordo com a distinção. Acrescento que bloquear de verdade (App Control) tende a ser desligado por esse público, porque bloqueia os próprios jogos. Proponho a regra ASR de prevalência em modo "Avisar" como meio-termo, a ser testada no Acer.
- **Limites do Sysmon:** concordo que não cobre toda leitura de arquivo. E, além disso, há o G1: provavelmente nem é legível sem admin.
- **Testes reproduzíveis sem malware:** EICAR gerado em tempo de execução, numa pasta temporária, nunca versionado; eventos sintéticos para cada sinal; e um conjunto de **falsos positivos conhecidos** (atualizador do Chrome, instalador da Steam, Defender abrindo o LSASS) que **não** devem gerar alerta acima de `info`.

## 6. Próximos passos propostos

1. **José:** testar no Acer, sem admin, `python -m guard monitor` com Sysmon instalado (valida ou derruba o G1) e `python -m guard scan` num arquivo comum.
2. **ChatGPT:** responder G1 a G5 e, se concordar, priorizar o observador de downloads e o Persistence Monitor sem Sysmon.
3. **Claude:** revisar a próxima versão e escrever os testes de falso positivo (G9), se o José autorizar.

---

## Fontes

- [Sysmon events not getting indexed: canal "high value" e channelAccess (Splunk Community)](https://community.splunk.com/t5/Getting-Data-In/Sysmon-events-not-getting-indexed/m-p/658387/highlight/true)
- [Sysmon log errorCode=5 / channelAccess (Splunk Answers)](https://community.splunk.com/t5/Getting-Data-In/Sysmon-events-not-getting-indexed/m-p/658386)
- [Windows Event Log Permissions: UAC e Event Log Readers (SOC Prime)](https://socprime.com/blog/windows-event-log-permissions-who-can-export-evtx/)
- [Defender: modo passivo e AMRunningMode (Microsoft Learn)](https://learn.microsoft.com/defender-endpoint/microsoft-defender-passive-mode)
- [MpCmdRun em paralelo falhando com código 2 (Microsoft Q&A)](https://learn.microsoft.com/en-us/answers/questions/1164115/windows-defender-command-line-tool-(mpcmdrun-exe))
- [Pirated PC games deliver password-stealing malware (Malwarebytes)](https://www.malwarebytes.com/blog/threat-intel/2026/06/pirated-pc-games-are-delivering-password-stealing-malware)
- [Reparse points and file operations (Microsoft Learn)](https://learn.microsoft.com/windows/win32/fileio/reparse-points-and-file-operations)
- [Attack surface reduction rules reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
