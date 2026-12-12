# NitroGameGuard 1.0 — critérios de aceitação
Proposta de controle enviada pelo mantenedor em 2026-12-12. Marcar somente após implementação, revisão e evidência. 100% de requisitos não significa proteção absoluta.

## Fundação
- [ ] Unificar as versões do ChatGPT e Claude
- [ ] Corrigir os testes reprovados no Windows
- [ ] Resolver vulnerabilidades identificadas nas auditorias
- [ ] Consolidar o código na branch principal

## Prevenção
- [ ] Monitorar downloads e subpastas automaticamente
- [ ] Validar conclusão e integridade dos downloads
- [ ] Validar resultados reais do Defender
- [ ] Implementar integração com políticas de execução
- [ ] Testar bloqueio preventivo em ambiente descartável
- [ ] Detectar indisponibilidade da proteção

## Proteção pessoal
- [ ] Validar isolamento de contas
- [ ] Implementar monitoramento de integridade
- [ ] Validar proteção contra ransomware
- [ ] Implementar recuperação por backup
- [ ] Testar cofre criptográfico opcional
- [ ] Implementar central de emergência

## Qualidade e distribuição
- [ ] Implementar interface gráfica
- [ ] Implementar notificações do Windows
- [ ] Validar permissões de usuário padrão
- [ ] Medir desempenho no Acer Nitro
- [ ] Testar falsos positivos e lacunas de detecção
- [ ] Implementar atualizações autenticadas
- [ ] Preparar instalador assinado
- [ ] Realizar auditoria final independente

## Evidência exigida
Para cada item: commit/PR, comando de teste, ambiente, resultado, limites, revisão independente e aprovação humana. Para políticas de execução: ambiente descartável, auditoria primeiro, compatibilidade e rollback. Para criptografia: preservar originais e testar recuperação. Nunca desativar Defender, nunca coletar credenciais, nunca executar malware real.
