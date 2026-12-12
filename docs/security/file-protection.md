# File Shield, integridade e recuperação
## Inspeção
Inspecionar arquivos selecionados sem executá-los: tipo real, extensão, SHA-256, assinatura Authenticode, origem quando disponível e solicitação de scan Defender. Uma assinatura válida não garante segurança. YARA-X é candidato opcional para regras defensivas revisadas; nunca marcar um arquivo como seguro apenas pela ausência de alertas.

Arquivos compactados: limites de profundidade, número de entradas, tamanho expandido e razão de compressão; rejeitar path traversal, links/reparse points e destinos fora de diretório temporário controlado. Não executar conteúdo nem extrair automaticamente arquivos desconhecidos.

## Integridade e ransomware
- Baseline de arquivos/pastas escolhidos pelo usuário; comparar hashes e registrar criação, alteração, exclusão e lacunas de monitoramento. Não confundir baseline com atestado de confiança.
- Usar Controlled Folder Access inicialmente em modo de auditoria, mediante consentimento, sem alterar políticas automaticamente. App Control for Business é candidato a controle de execução; testar em auditoria primeiro.
- Alertas explicáveis; nenhuma ação destrutiva ou bloqueio automático baseado apenas em heurísticas.
- Usar quarentena real do Defender. Staging manual da alpha não é sandbox nem barreira segura; revisar condições de corrida, ACL, links, hardlinks e restauração antes de qualquer uso real.
- Backup versionado, separado do usuário/processo comum, com cópia offline ou imutável quando viável. Não sobrescrever originais na restauração. Testar a recuperação.
- Logs locais com retenção, minimização e possibilidade de revisão humana. Não coletar dados de credenciais ou transmitir arquivos por padrão.

## Contas e rede
Sysmon registra eventos configurados, não oferece proteção completa de conta. Acesso a LSASS e conexões com indicadores conhecidos são sinais de revisão, não prova de malware. Não inspecionar cookies, tokens ou senhas. Recomendar MFA/passkeys, atualizações, menor privilégio e fontes confiáveis. Network Shield começa com IOC local, não bloqueia tráfego automaticamente.

## Laboratório
Usar arquivos fictícios e eventos sintéticos. Testar alterações legítimas de saves, atualizações de jogos, caminhos longos, reparse points, arquivos em uso, falha de provedor, eventos truncados, falso positivo e recuperação. Não usar malware real nem simular criptografia em massa sobre arquivos do usuário.
