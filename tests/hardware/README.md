# Roteiro Acer — evidência pendente
1. VM descartável com Windows 11, sem excluir arquivos do Defender; confira origem e commit. Execute VALIDAR.cmd.
2. Teste conta padrão e administrador filtrado UAC; compare o resultado com Configurações do Windows.
3. Valide o procedimento oficial EICAR somente na VM, inclusive arquivo compactado, sem executar malware e sem desligar proteção.
4. Em uma pasta de teste com documentos sintéticos, rode `py -3 -m nitroguard.service.agent --folder C:\Test\Docs --cycles 12`. Modifique doze documentos fictícios; confirme alerta de revisão, não veredito de malware. Verifique histórico da GUI.
5. Teste inventário antes/depois de uma instalação legítima autorizada na VM; registre limites. Não crie persistência de malware.
6. Teste a cópia e restauração com hash correto e errado, sem sobrescrever. Preserve originais.
7. No Acer, repita diagnóstico sem administrador. Compare CPU/RAM/SSD e FPS/1% low em três execuções comparáveis, com e sem agente; modo gamer mantém a cadência. Sem resultados até execução.
8. Registre versão, commit, cenário, duração, resultado, cobertura e limitações; omita nomes, caminhos pessoais e dados de conta. Não enviar logs brutos.
