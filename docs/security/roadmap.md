# Roadmap e critérios de aceitação
Dependência: PR #2 (GUARD-002), alpha inicial, sujeito a revisão e aprovação. GUARD-003 documenta propostas; nenhum módulo novo está implementado nesta entrega.

| Prioridade | Tarefa | Critério |
|---|---|---|
| P0 | Validar alpha e corrigir staging | CI e testes reais em Windows com arquivos fictícios; revisão independente |
| P1 | File Shield / Integrity Engine | Baseline consentida, detecção de mudanças, limites de IO e erros explícitos |
| P1 | Crypto Vault | AEAD de cópias autorizadas, autenticação e recuperação testada, originais preservados |
| P1 | Anti-Ransomware / Recovery | Auditoria de controles nativos e restauração de backup separado |
| P2 | Guard Engine | Authenticode, regras defensivas revisadas, tratamento de resultados inconclusivos |
| P2 | Account/Network Shield | Cobertura e lacunas de eventos documentadas, sem coleta de credenciais |
| P2 | Game Mode | Benchmark reproduzível, sem desligar Defender |
| P3 | Interface / isolamento | Privilégio mínimo e sandbox nativo compatível; auditoria de IPC |
| P3 | Atualizações | Manifestos assinados, rollback e proteção contra downgrade |

Metas experimentais, não medições: RAM residente em repouso <=80 MB, CPU em repouso <=1% (definir normalização por CPU total), impacto médio de FPS <=2%, GPU dedicada 0% em repouso. Medir picos, p95 de frame time, 1% lows, IO e alertas perdidos. Comparar Guard desligado/ligado com Defender sempre ativo, mesmos jogos/cenas/configurações e repetições. Não prometer metas antes de dados.

Revisão cruzada: Claude deve avaliar modelo de ameaças, criptografia, recuperação, permissões e disponibilidade dos mecanismos Windows. José aprova. Nenhum merge automático.
