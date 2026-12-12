# Arquitetura proposta
## Escopo
Windows 11, computadores pessoais e gamers, referência inicial notebook com 8 GB de RAM. Complemento ao Defender, não substituto de antivírus/EDR corporativo. Objetivos: preservar arquivos, identificar alterações e eventos suspeitos, proteger cópias autorizadas e reduzir risco de perda de contas. Não tornar seguro software desconhecido.

## Camadas e fronteiras
1. Interface sem elevação por padrão: escolhas, alertas e revisão humana.
2. Core: política versionada, classificação explicável, estados observado/inconclusivo/ameaça confirmada por provedor, limites e fila de eventos.
3. Módulos: File Shield, Crypto Vault, Integrity Engine, Account Shield, Network Shield, Anti-Ransomware, Recovery Engine e isolamento.
4. Adaptadores Windows: Defender, Sysmon, App Control for Business, Controlled Folder Access, Firewall, DPAPI, CNG/TPM e NTFS.
5. Armazenamento local: logs minimizados, SQLite com ACL, retenção configurável; nenhuma senha, token, cookie ou conteúdo de credenciais.
6. Modo gamer: orçamento de CPU/memória/IO, adiar tarefas não urgentes, sem desativar proteção nativa.

Separar operações privilegiadas do processo de interface. Uma futura comunicação IPC deve autenticar o cliente, validar comandos e paths, limitar permissões e não aceitar comandos arbitrários. Preferir APIs do sistema. Não desenvolver driver kernel nesta etapa. Não executar arquivos desconhecidos no Guard; eventual sandbox depende de mecanismo de isolamento real e disponível na edição do Windows.

## Modelo de ameaças
| Ameaça | Controle proposto | Risco residual |
|---|---|---|
| Downloads adulterados | Hash, assinatura, Defender | Malware novo ou arquivo assinado malicioso |
| Infostealer | Proteção nativa e sinais de eventos | Malware no mesmo usuário pode acessar sessões; não ler cookies |
| Ransomware | Controlled Folder Access, backup separado | Privilégios elevados ou backups acessíveis |
| Alteração de arquivo | Baseline consentida e comparação SHA-256 | Baseline comprometida; corrida de arquivos |
| Roubo de dispositivo | BitLocker e cofre de cópias | Dados abertos durante sessão desbloqueada |
| Atualização adulterada | Manifesto assinado, versão e rollback seguro | Comprometimento do assinante |
| Adulteração de logs | ACL e autenticação de registros | Atacante privilegiado pode apagar logs; HMAC não impede exclusão |

## Organização proposta (não criada como código)
- core/{security_engine,policy_engine,risk_engine}
- security/{file_shield,account_shield,network_shield,anti_ransomware,integrity_monitor}
- cryptography/{key_manager,secure_vault,signatures}
- isolation/{sandbox,quarantine}
- recovery/{backup,restore}
- windows/{defender,sysmon,firewall,dpapi}
- performance/{game_mode,resource_monitor}
- database, interface, security_lab, tests, docs, .ai

Manter a alpha Python do PR #2 até existir evidência que justifique migração. Rust é candidato ao motor; C#/.NET à interface e integração Windows; SQLite ao registro local; PowerShell a operações administrativas restritas. Não impor migração prematura.
