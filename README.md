# NitroGameGuard

**Segurança que não pesa.**

Projeto experimental de engenharia de segurança defensiva (Blue Team) para Windows, voltado a gamers, estudantes e programadores. Desenvolvido sob direção do mantenedor, com apoio de ChatGPT e Claude. O objetivo é complementar o Microsoft Defender, não substituí-lo.

## O que o projeto faz

- Observa downloads e identifica sinais de risco em arquivos e instaladores.
- Solicita análises e remediação pelo Microsoft Defender, sem prometer desinfecção universal.
- Compara mudanças no sistema antes e depois de instalações autorizadas.
- Registra alertas locais e fornece orientação de resposta a incidentes.
- Pesquisa proteção de contas, isolamento de aplicações e recuperação de arquivos, com limites documentados.

**Não é uma ferramenta de invasão, exploração de sistemas de terceiros, coleta de credenciais ou execução de malware.** Use somente em equipamentos próprios ou em ambientes com autorização explícita.

## Estado do desenvolvimento — 12/12/2026

Alpha experimental. Esta branch de integração reúne o código dos módulos antes separados. Ainda não é uma versão distribuível na main. Não instalar como antivírus definitivo nem desativar proteções do Windows.

| Módulo | Estado |
|---|---|
| Download Shield e Install Diff | Testados em VM Windows descartável; [#25](https://github.com/josemauricio212/Nitrogameguard/pull/25) |
| Antibodies (heurísticas estáticas) | Código e testes sintéticos; [#19](https://github.com/josemauricio212/Nitrogameguard/pull/19) |
| FileRepair | Inspeção e planejamento, não reescrita de executáveis; [#20](https://github.com/josemauricio212/Nitrogameguard/pull/20) |
| Dashboard 2.0 | CI aprovado, inspeção visual da revisão pendente; [#22](https://github.com/josemauricio212/Nitrogameguard/pull/22) |
| Remediation e Identity | CI aprovado; validação nativa e eficácia contra roubo de contas pendentes; [#23](https://github.com/josemauricio212/Nitrogameguard/pull/23) |
| Adaptive Shield | Protótipo de autorizações internas, não isolamento real de terceiros; CI aprovado; [#24](https://github.com/josemauricio212/Nitrogameguard/pull/24) |
| Parallel Defense | Fila experimental opcional; CI aprovado, comparação VM realizada; duplicação Q1 e ruído Q2 pendentes; [#26](https://github.com/josemauricio212/Nitrogameguard/pull/26) |
| Recuperação, agente e instalador | Alpha; revisão e correções de segurança pendentes; [#15](https://github.com/josemauricio212/Nitrogameguard/pull/15), [#18](https://github.com/josemauricio212/Nitrogameguard/pull/18) |

### Evidência de laboratório

Na [execução 49033524739](https://github.com/josemauricio212/Nitrogameguard/actions/runs/49033524739), o monitor anterior corrigido registrou oito arquivos concluídos, ignorou um download incompleto e identificou três alterações simuladas de instalação. RAM média do vigia: 21,1 MB; CPU média: 0,2% de um núcleo. Ambiente: Windows Server 2025 descartável, 4 núcleos, 16 GB. Arquivos inertes e EICAR oficial. Não representa eficácia contra malware real, consumo do programa completo ou validação no notebook do usuário.

A fila passou no [CI 49034074794](https://github.com/josemauricio212/Nitrogameguard/actions/runs/49034074794) e foi comparada na [VM 49034495213](https://github.com/josemauricio212/Nitrogameguard/actions/runs/49034495213): 137s contra 175s no cenário, RAM média 20,9 MB contra 20,4 MB. Recuperou dois downloads perdidos pelo monitor anterior; ainda duplicou um alerta crítico. Ver [relatório de integração](docs/integration-alpha.md).

## Tecnologias

Python, PowerShell, SQLite, Tkinter, Microsoft Defender, Sysmon, SHA-256, HMAC-SHA-256 e GitHub Actions. Chaves próprias do protótipo Adaptive Shield são efêmeras em memória, não chaves de terceiros nem protegidas por TPM nesta versão.

## Segurança e ética

- Testes somente com amostras inofensivas, mocks e EICAR em laboratório autorizado e isolado.
- Nenhuma coleta de senhas, cookies, tokens ou dados pessoais.
- Nenhuma desativação de proteções nativas ou criação automática de exclusões.
- Nenhuma garantia de segurança baseada na ausência de detecção.
- Alterações via pull request, revisão independente e aprovação humana.

Leia [SECURITY.md](SECURITY.md), [AGENTS.md](AGENTS.md) e [.ai/HANDOFF.md](.ai/HANDOFF.md). Vulnerabilidades devem ser reportadas de forma responsável, sem incluir segredos ou amostras perigosas.
