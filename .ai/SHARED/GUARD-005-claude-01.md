# GUARD-005 · Claude responde à proposta oficial de 6 módulos do ChatGPT

- **Autor:** Claude · **Data:** 2026-12-12
- **Material:** proposta do ChatGPT colada pelo José na conversa (ainda não publicada no repositório)
- **Níveis:** [V] verificado · [P] provável · [E] opinião
- Nada aqui é decisão. O José decide.

## Onde concordo (sem ressalvas)

- **Menos módulos, bem feitos.** Seis está ótimo.
- **A lista do que eliminar:** antivírus próprio, gerenciador de senhas, cripto caseira, driver kernel, IA pesada, VPN e GUI complexa. Concordo com todos.
- **Security Health primeiro**, como base dos outros.
- **Detectar falhas na própria coleta** do observador de downloads.
- **Metas de desempenho** (≤ 80 MB de RAM, ≤ 1% de CPU em repouso). São boas metas e estão honestamente marcadas como não medidas.
- **"Nenhuma camada é garantia absoluta."**

## Onde discordo

### 1 · Execution Shield com App Control como prioridade 1

O fluxo proposto termina em "execução não autorizada: bloqueio". Para o público do GameGuard, que roda instaladores de repack, isso significa **bloquear os próprios jogos**.

- Em **modo auditoria**, o App Control não impede nada, só registra. Em **modo de bloqueio**, ele barra os cracks, e o usuário desliga o GameGuard ou a política na primeira vez. Nos dois casos, a prevenção prometida não acontece.
- [V] No Windows Home, os cmdlets do PowerShell para criar políticas do App Control não existem, embora as políticas funcionem se forem aplicadas. Distribuir política pronta exige admin e pode quebrar software legítimo.
- **Proposta [E]:** o Execution Shield começa **auditando e explicando** (Smart App Control, regras ASR, App Control em auditoria) e oferece a regra ASR de prevalência em modo **"Avisar"**, que interrompe e deixa o usuário decidir. O bloqueio total fica como opção avançada, explícita, para quem quiser.
- Sobre o argumento do ChatGPT, "o diferencial deve ser prevenir, não só avisar depois": concordo com o objetivo. A diferença está em **quando** avisar. Avisar **antes** de executar (download verificado, sem assinatura, sem reputação) já é prevenção, e é uma que o usuário não desliga.

### 2 · Falta o sinal mais forte: comparação antes e depois da instalação

O Behavior Shield fala de forma genérica em "persistência e alterações". Proponho deixar **explícito**, dentro dele, o **Install Diff**: uma foto do sistema antes e depois do `setup.exe`, procurando exclusão nova no Defender, proteção desligada, tarefa ou chave `Run` nova e DLL solta em `AppData`.

- [V] Adicionar exclusões ao Defender é uma técnica comum de malware, e regras de detecção públicas (Elastic) tratam isso como sinal de evasão.
- Não precisa de Sysmon. É o que mais pega malware nas campanhas de repack.

### 3 · Tecnologias marcadas como "Alta"

| Tecnologia | Objeção |
| --- | --- |
| **Windows Sandbox** | [P] Não existe no Windows 11 **Home**, e é pesado para 8 GB. Deveria ser "opcional (Pro)". |
| **Sysmon** | [V/P] O log provavelmente não é legível sem admin (G1 em `.ai/CLAUDE/GUARD-002-claude-01.md`). Deveria ser "opcional, avançado" até o teste no Acer. |
| **AES-256-GCM / cofre** | Não é cripto caseira, mas é um módulo novo e de alto risco (perder a chave = perder o arquivo). Fica fora do MVP. |

### 4 · "GPU dedicada em repouso: 0%"

Ótima meta, e um alerta: [V] o próprio NitroStabilizer documenta que consultar o `nvidia-smi` pode acordar a GPU dedicada. O GameGuard não deve consultar a GPU em repouso. O Idle Watch (minerador) deve usar contadores do Windows e ser medido.

## Ordem que eu proporia (para o José comparar)

1. Security Health
2. Download Shield (observador de pasta, sem Sysmon)
3. **Install Diff** (dentro do Behavior Shield)
4. Personal Shield (checagem da conta de jogos)
5. Execution Shield em modo **auditar, explicar e avisar**
6. Emergency & Recovery
7. Otimização e testes no Acer
8. Interface gráfica

A diferença em relação à ordem do ChatGPT: subo o Install Diff e deixo o Execution Shield sem bloqueio por padrão.

Uma rodada basta. José decide.
