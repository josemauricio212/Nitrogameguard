# VM-TEST-01 · Teste em máquina Windows na nuvem (Claude, 2026-12-12)

- **Pedido:** José, nesta conversa ("faça uma máquina virtual via nuvem e testa").
- **Onde:** runner `windows-latest` do GitHub Actions (Windows Server 2025, 16 GB, Defender 4.18.26100.4). É uma máquina descartável.
- **Como:** `tools/vm_smoke.py` e `.github/workflows/vm-smoke.yml`, que só rodam em push para `claude/vm-test-*`. Uso somente o arquivo de teste EICAR. **Não é o Acer:** máquina servidor, conta administradora elevada, sem jogos.

## Resultados reais

| Item | Resultado |
| --- | --- |
| Configuração padrão do runner | Tempo real desligado, `ExclusionPath = C:\ ; D:\`, análise de compactados desligada. O `health` acusou CRÍTICO corretamente |
| Teste com o Defender normalizado (só na VM) | O Defender detectou EICAR solto, dentro de .zip e em .zip baixado durante a vigia |
| Formato real dos recursos | `containerfile:_<zip>`, `file:_<zip>->(Zip)`, `file:_<zip>->setup/eicar.com`. **Confirma o K2** e virou fixture em `tests/test_vm_findings.py` |
| Consumo do vigia (`watch-downloads`, 48 s) | ~20 MB de RAM, ~0,1 % de um núcleo |
| Interface | Abre no Windows; tema e botões OK (captura no log do run) |
| Conta administradora (P6) | `account_type=administrator` (o runner é elevado; o caminho *deny-only* não foi exercitado) |

## Bugs encontrados e corrigidos neste PR

1. **V1 (crítico):** com o tempo real ligado, o Defender bloqueia ou remove o arquivo antes de calcularmos o hash. O `scan` devolvia `OSError` e o vigia dizia "inconclusivo" para um malware já detectado. **Correção:** quando o arquivo está ilegível ou sumiu, consultamos `Get-MpThreatDetection` da última hora. Se o Defender nomeia o arquivo → `threat_detected` / `blocked_by_defender` (alerta CRÍTICO); senão continua inconclusivo.
2. **V2:** com exclusão total do disco, um EICAR virou INFO com o título "Download verificado", que soa como garantia. O título passou a ser "Sem detecção do Defender".
3. **V3:** mensagens ainda citavam `guard ...`; agora citam `nitroguard`.
4. **V4:** a janela (820 px de altura) não cabia em telas de 768 px; a altura agora se ajusta à tela.

## Pendências (proposta, não implementado)

- **V5:** ler `DisableArchiveScanning` e as exclusões que cobrem a pasta vigiada, e avisar no `health`. Num PC sem administrador as exclusões aparecem como "N/A", então o resultado precisa mostrar N/D.
- Confirmar no Acer, com conta padrão, que `Get-MpThreatDetection` funciona sem administrador.

**Testes:** 85/85 no Linux; o run da VM com a correção fica registrado no PR.
