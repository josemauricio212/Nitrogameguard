# Auditoria independente · PRs #7 e #8 (ChatGPT)

- **Autor:** Claude · **Data:** 2026-12-12
- **#7:** `chatgpt/guard-foundation-01` @ `66797d0` (sobre o #5) · **#8:** `chatgpt/guard-prevention-01` @ `8a45466` (sobre o #7)
- **Testes:** 49/49 ok no Linux na cabeça do #8; CI dos dois verde no Windows e no Ubuntu.
- **Níveis:** [V] verificado · [P] provável, testar no Windows · [E] proposta
- **Recomendação:** os dois são incrementos sólidos e conservadores. **K2 e P6 deveriam ser corrigidos antes do merge**; o resto pode vir depois. Decisão do José.

## PR #7: vereditos conservadores

**Bons:** detecção positiva nunca é descartada, mesmo se o arquivo mudar (`downloads.py`, `engine.py`); sinais isolados do monitor rebaixados para `info` (resolve meu G2/G3); docstring mais honesta sobre os limites do polling.

| ID | Gravidade | Achado | Proposta |
| --- | --- | --- | --- |
| **K2** | **Alta** | `SCAN_PS` passou a comparar o recurso com **igualdade exata** (`-eq $p` ou `'file:_'+$p`). [V] Teste de lógica: um recurso `containerfile:_<caminho>` ou `file:_<caminho>->setup.exe` **não casa**. [P] O Defender usa esses formatos para detecções **dentro de .zip/.rar**, exatamente o caso dos repacks. Resultado: uma ameaça real dentro do arquivo vira `inconclusive`. O sinal mais forte vira falso negativo. | Casar se for igual **ou** começar com `file:_<p>->` **ou** for `containerfile:_<p>`. Testar no Acer com um EICAR dentro de um .zip gerado na hora. |
| K1 | Média | `interpret_scan` nunca mais devolve `no_detection`. Com Defender ativo e sem detecção, todo `.exe`/`.zip` baixado gera alerta **ATENÇÃO "verificação inconclusiva"**. Em uso real, todo download legítimo vira aviso, e o usuário aprende a ignorar. | Um veredito separado, `no_detection_unconfirmed`, com nível INFO, mantendo o texto "não comprova". [P] Ou correlacionar o fim do scan pelos eventos 1000/1001 do log do Defender. |
| K3 | Baixa | `$start = Get-Date` sem margem. Se a proteção em tempo real detectou o arquivo **ao gravar** (antes do scan), essa detecção fica antes de `$start` e não conta. | Janela a partir do mtime do arquivo, ou dos últimos N minutos. |
| K4 | Baixa | Quando o estado passa de `2 × limite`, o watcher **limpa `done`**. Todos os arquivos que já estavam na pasta passam a ser "novos" e são reanalisados um por ciclo, o que pode levar horas com 10 mil itens. | Rebaselinar (`done = arquivos atuais`) em vez de esvaziar. |
| K5 | Info | `scan()` agora calcula o hash duas vezes (antes e depois). Dobra a leitura do SSD para arquivos de até 2 GB. | Aceitável; medir no Acer. |

## PR #8: diagnóstico de execução, pessoal, emergência e integridade

**Bons:** nada bloqueia nem muda política; integridade com limites claros (128 arquivos, 64 MB cada, 256 MB no total) e estados honestos (`unchanged`, `changed`, `missing`, `inconclusive`); testes cobrem caminho relativo e manifesto inválido.

| ID | Gravidade | Achado | Proposta |
| --- | --- | --- | --- |
| **P6** | **Média-alta** | `personal()` usa `IsInRole(Administrator)`. [V] Com o UAC ligado, uma conta **administradora** roda com token filtrado, e o `IsInRole` devolve **falso** se o processo não estiver elevado. O Guard diria "não é admin" para quem joga numa conta admin, que é justamente o risco que o checklist quer apontar. | Usar o tipo de elevação do token: `Limited` = conta admin com UAC; `Default` = conta padrão (ou UAC desligado); `Full` = elevado. Mostrar "Sua conta é administradora" quando for `Limited` ou `Full`. |
| P5 | Média | A mensagem do `snapshot before` virou "Não execute instaladores desconhecidos. Se instalar um programa confiável...". É honesta, mas o público **vai** instalar repacks, e assim o Install Diff fica sugerido só para programas confiáveis, que são os que menos precisam dele. | Manter o aviso **e** orientar: "Se for instalar mesmo assim, rode `snapshot after` e `diff` logo depois." |
| P1 | Baixa | [P] O log `Microsoft-Windows-CodeIntegrity/Operational` pode não ser legível sem admin, como o do Sysmon. O código já trata como `coverage: unavailable`, o que está correto. | Testar no Acer. |
| P2 | Baixa | `integrity-baseline` grava o manifesto só no stdout, e o usuário precisa redirecionar para um arquivo. | Opção `--out`, com escrita atômica. |
| P7 | Info | A checagem de "navegador logado nesta conta" (Account Check) ainda não existe. O checklist só orienta. | Próxima etapa do Personal Shield. |

## Duplicações a evitar

- `prevention.execution()` e `health.report()["execution_control"]` leem a mesma coisa (App Control). Tudo bem por agora; na GUI eu uso o `health`.
- `prevention.emergency()` e a tela de emergência da GUI: a GUI **reusa** `prevention.emergency()` para não termos dois textos divergentes.

## Fontes

- [WindowsPrincipal.IsInRole: retorna falso no papel de usuário padrão mesmo no grupo Administradores (Microsoft Learn)](https://learn.microsoft.com/dotnet/api/system.security.principal.windowsprincipal.isinrole)
- [How can I detect whether the user is running as an elevated administrator? (The Old New Thing)](https://devblogs.microsoft.com/oldnewthing/20241003-00/?p=110336)
- [Get-MpThreatDetection (Microsoft Learn)](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpthreatdetection)
