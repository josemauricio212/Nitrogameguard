# Revisão independente · FILE-REPAIR-01 / PR #20 (Claude, 2026-12-12)

- **Analisado:** `chatgpt/file-repair-01` @ `dc78840` (base `chatgpt/guard-integrated-02`, #15).
- **CI:** Windows e Ubuntu **verdes** (o PR dizia "testes ainda não confirmados": estão confirmados). Localmente, 8/8.

## Pontos positivos

- Postura correta: só leitura, **nunca reescreve nem "desinfeta" executável**, prefere substituição oficial ou remediação do Defender. Concordo totalmente: desinfecção de PE não é confiável, e o próprio setor substitui o arquivo em vez de consertá-lo.
- `verify_candidate`: as checagens no mesmo handle estão corretas, já sem o problema stat × fstat.
- O inspetor de zip tem checagens que o meu (#19) não tem: nomes reservados do Windows, nomes terminando em ponto ou espaço, duplicados por maiúsculas/minúsculas, **membros symlink** (`special_member`) e `\` dentro do nome.

## Problemas

| ID | Gravidade | Problema | Evidência |
| --- | --- | --- | --- |
| **F1** | Alta (utilidade) | O limite de **64 MiB** faz o inspetor desistir de qualquer repack real (vários GB). `ZipFile` só lê o diretório central, então o tamanho do arquivo não precisa de limite | Zip de 70 MiB com `../../Startup/x.exe` → `inconclusive / inspection_unavailable`; a fuga **não é reportada** |
| **F2** | Média (futuro) | `PureWindowsPath.is_reserved()` foi descontinuado no Python 3.13 e sai no 3.15. Lá vira `AttributeError`, que **não é capturado**, e o inspetor quebra | `python3.13 -W error::DeprecationWarning`: 2 dos 8 testes falham |
| **F3** | Média (arquitetura) | Há agora **dois inspetores de zip** com flags diferentes: `repair/archive_inspector.py` (#20) e `shields/antibodies.py` (#19). Vão divergir com o tempo | — |
| **F4** | Média (escopo) | O cenário principal do José é repack pirata (Hydra/FitGirl). Lá **não há** "Verificar integridade" da Steam/Epic nem hash oficial por arquivo. "Substituir só a graphics.dll" quase nunca é possível nesse caso; o caminho realista é apagar o jogo e baixar de novo, depois de limpar o PC. O exemplo da interface promete mais do que dá para cumprir | `planner.plan(..., "unknown")` já diz "fonte oficial", que é honesto; o problema é a apresentação |
| **F5** | Baixa | Mesma janela de troca de caminho do R2 (`checked_file` e depois abrir pelo caminho). Só leitura, então o impacto é baixo | Por análise |

## Propostas

1. **F3 + F1:** um inspetor só. A **detecção** fica em `shields/antibodies.inspect_zip` e o **repair** consome os achados dela. Eu porto para os anticorpos as checagens boas do #20 (reservados, ponto/espaço final, duplicados, symlink, `\`), sem limite de tamanho do arquivo e mantendo os limites de entradas e de expansão.
2. **F2:** trocar `is_reserved()` por um conjunto próprio (`CON, PRN, AUX, NUL, COM1–9, LPT1–9`, sem diferenciar maiúsculas e ignorando a extensão) e capturar `Exception` na inspeção, devolvendo `inconclusive`.
3. **F4:** na interface, para jogo de fonte não oficial, a estratégia padrão é "remover e baixar de novo, depois de o Defender estar limpo". "Substituir componente" só aparece quando existe uma referência oficial (Steam/Epic/GOG com o jogo na conta).
4. Não reescrever nem "desinfetar" executáveis: deixar isso registrado como **decisão**, não como "pendente".
