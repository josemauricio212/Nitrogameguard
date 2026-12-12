# Contrato de veredito (v1)

Saída de `engine.scan.interpret_scan` e de qualquer análise de arquivo. **Nunca existe o veredito "seguro".**

| verdict | Quando | Nível do alerta |
| --- | --- | --- |
| `threat_detected` | O Defender relatou uma detecção correlacionada ao arquivo, inclusive dentro de um compactado (`containerfile:_`, `->`) | critical |
| `no_detection_unconfirmed` | Defender utilizável e nenhuma detecção correlacionada. A conclusão da análise não é comprovada | info |
| `inconclusive` | Resposta sem dados, arquivo mudou durante a análise, ou erro | attention |
| (Defender indisponível) | Modo passivo, tempo real desligado ou consulta falhou | unavailable |

## Fronteiras

- `windows/` é a única camada que chama PowerShell ou a API do Windows. `shields/` recebe dados prontos, para ser testável no Linux.
- `shields/` não notifica nem abre janela: devolve `Alert`. `notify/` e `ui/` só leem o `AlertStore`.
- Mudar um contrato exige PR próprio com revisão do outro agente e aprovação do José.
