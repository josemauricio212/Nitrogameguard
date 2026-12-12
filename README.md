# NitroGameGuard — alpha 0.1

Complemento experimental do Microsoft Defender para Windows 11. Python 3.11+; sem dependências Python externas, sem telemetria remota. Não é antivírus, sandbox, bloqueador em tempo real ou garantia contra roubo de contas.

## Uso (PowerShell, na pasta do projeto)

- `python -m nitroguard inspect "C:\Users\Demo\Downloads\arquivo.exe"` — hash SHA-256 e extensão suspeita. Não executa o arquivo; resultado sempre inconclusivo.
- `python -m nitroguard scan "C:\Users\Demo\Downloads\arquivo.exe"` — solicita análise personalizada ao Defender, que pode remediar conforme sua política. Confira Histórico de proteção. Pode exigir elevação apenas para a operação do Defender. Não execute o Guard inteiro como administrador.
- `python -m nitroguard monitor --cycles 4` — leitura de eventos Sysmon 1, 3, 10, se instalados e configurados pelo usuário; alertas de execução em Downloads/Temp e acesso de leitura a LSASS. Não detecta roubo de cookies, nem lê credenciais.
- `python -m nitroguard monitor --game-mode --cycles 4 --ioc-file indicators.txt` — coleta limitada, a cada 60 s; arquivo opcional com um IP conhecido por linha. Sem indicadores não gera alertas de IP; não bloqueia tráfego.
- `python -m nitroguard hold "C:\Users\Demo\Downloads\arquivo.exe" --confirm` — move manualmente para pasta local, sem executar, somente Downloads padrão e mesmo volume. **Não é quarentena segura**; use o Histórico de proteção do Defender para quarentena de malware. Não use com arquivos reais suspeitos até revisão de segurança. Metadados locais preservam origem; recuperação manual somente após avaliação por Defender, sem sobrescrever arquivos.
- `python -m nitroguard lab` — dados fictícios, sem iniciar processos ou abrir conexões.
- `python -m unittest discover -s tests -v` — testes unitários.

### Interface gráfica e notificações

- **Dois cliques em `INICIAR.cmd`** (ou `python -m nitroguard gui`) abre a janela: verificar proteções, vigiar a pasta de downloads, "Antes de instalar" / "Depois de instalar", lista de alertas (marcar como visto, resolvido, falso positivo) e botão de Emergência. Sem dependências além do Python oficial com Tcl/Tk.
- **Notificações na área de trabalho** (Windows) para `health`, `watch-downloads`, `diff` e na janela: INFO só no histórico; ATENÇÃO limitada a 5 por hora e agrupada; ALTO espera o jogo em tela cheia terminar; CRÍTICO e SEM PROTEÇÃO aparecem na hora e repetem (5 min, depois a cada 30 min) até serem marcados como vistos. A notificação mostra só o título e o que fazer, nunca caminhos completos. Use `--no-notify` para desligar.

![Interface alpha](docs/gui-alpha.png)

### Fluxo recomendado (MVP, sem administrador)

1. `python -m nitroguard health` — **Security Health**: estado do Defender (modo ativo/passivo, tempo real, proteção contra adulteração, idade das assinaturas), firewall, proteção contra ransomware e Smart App Control. Somente leitura.
2. `python -m nitroguard watch-downloads "C:\Users\Demo\Downloads"` — **Download Shield**: vigia a pasta (por exemplo a do Hydra), espera cada download terminar (ignora `.aria2`, `.part`, `.crdownload`), confere hash, origem (Mark of the Web) e assinatura, e pede verificação ao Defender **um arquivo por vez**. Use `--interval`, `--cycles`, `--no-defender` e `--scan-existing` conforme necessário.
3. Antes de instalar um jogo: `python -m nitroguard snapshot before`. Depois da instalação: `python -m nitroguard snapshot after` e `python -m nitroguard diff` — **Install Diff**: mostra exclusão nova no Defender, proteção desligada, programa novo na inicialização, tarefa agendada ou serviço novo e executáveis novos em AppData/Temp.
4. `python -m nitroguard alerts` — alertas pendentes; `python -m nitroguard alerts --mark ID seen|resolved|false_positive`.

Resultados possíveis da verificação: `threat_detected`, `no_detection` (só quando o Defender está ativo, em tempo real e atualizado), `inconclusive` e `low_risk_type_not_scanned`. **Nunca "seguro".** Alertas são gravados em `%LOCALAPPDATA%\NitroGameGuard\alerts.db` antes de aparecerem na tela, com níveis CRITICO, ALTO, ATENCAO, INFO e SEM PROTECAO. O GameGuard **avisa**; não bloqueia, não apaga e não altera configurações do Windows.

## Limites e segurança

Não instala Sysmon automaticamente, não muda firewall/Defender e não coleta linhas de comando, tokens, senhas, cookies ou conteúdo de processos. Alertas são hipóteses; eventos ausentes, permissões insuficientes, truncamento e perda entre amostras podem causar falsos negativos. Sem serviço residente, GUI, reputação online, proteção antitamper ou bloqueio de execução. Operações sobre arquivos podem sofrer corrida TOCTOU; não tratar staging como barreira de segurança. Consumo real no Nitro 8 GB ainda não medido. Não usar com malware real.

Fontes: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Start-MpScan](https://learn.microsoft.com/powershell/module/defender/start-mpscan). Protocolo: [AGENTS.md](AGENTS.md).

## Estrutura do código

O pacote se chama `nitroguard` (`python -m nitroguard ...`). `python -m guard ...` continua funcionando como atalho. Visão geral em `docs/ARCHITECTURE.md`; formatos compartilhados em `contracts/`.
