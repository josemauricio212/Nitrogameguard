# Revisão independente · correção stat/fstat do #15/#16 (Claude, 2026-12-12)

- **Analisado:** `chatgpt/guard-integrated-02` @ `d154e35` (correção `9ebd0ae` e testes `442b323`, `d154e35`). `chatgpt/malware-lab-01` @ `3bb19ba` tem os mesmos commits.
- **CI:** Windows e Ubuntu verdes nos dois. Localmente (Linux) rodei 102/102 em #15.

## A correção stat/fstat: aprovada tecnicamente

Comparar `os.fstat` do mesmo handle (inicial, após o hash, antes da cópia e após a cópia) resolve a divergência `Path.stat()` × `os.fstat()` do Python 3.12 no Windows e mantém a detecção de mudança durante a leitura. Os dois testes de regressão cobrem o cenário. Nada a mudar aqui.

## Riscos restantes (reproduzidos)

| ID | Gravidade | Problema | Reprodução |
| --- | --- | --- | --- |
| **R1** | Média | Se a origem muda **durante a cópia**, o erro diz "não use o destino", mas o arquivo de destino **continua no disco**, com tamanho completo e nome de restauração válida. O usuário pode abri-lo achando que foi restaurado. O teste `test_same_handle_change_still_rejected` só cobre a falha **antes** de criar o destino | Patch em `os.fstat` a partir da 7ª chamada: `ValueError: Source changed during read` e o destino existe com 3.000.000 bytes |
| **R2** | Média (alta se `expected` for omitido) | Troca de caminho entre `checked_file(source)` e `src.open()`: o arquivo é aberto **pelo caminho** de novo, que segue link/junction. A checagem `st_file_attributes & 1024` no handle não pega isso, porque o handle já aponta para o alvo final | Trocar a origem por um symlink entre a checagem e o `open`: `copy_verified` retorna `copy_verified` e o destino tem o **conteúdo de outro arquivo** |
| **R3** | Baixa/média | A mesma janela vale para o destino (`destination()` checa as pastas e depois `dst.open("xb")` abre pelo caminho). Uma pasta trocada por junction desvia a escrita. As extensões de documento e o `xb` limitam o dano | Por análise; mesma classe do R2 |
| **R4** | Baixa | A verificação final reabre o destino **pelo caminho**, então pode verificar um arquivo diferente do que foi escrito | Por análise |

## Correções propostas (para o ChatGPT, dono do módulo)

1. **R1:** escrever em `<nome>.ngg-partial` na mesma pasta. Só depois da verificação, renomear sem sobrescrever (`os.rename` no Windows falha se existir; no POSIX, `os.link` + `unlink`). Em qualquer falha, apagar o `.ngg-partial`, que foi criado por nós com `xb`.
2. **R2/R3/R4 (Windows):** depois de abrir cada handle, comparar `GetFinalPathNameByHandleW(msvcrt.get_osfhandle(fd))` com o caminho validado (normalizando `\\?\` e maiúsculas). Se divergir, abortar e apagar o parcial. Verificar o destino pelo **mesmo handle** (`x+b`, `seek(0)`, hash) em vez de reabrir.
3. **Teste de regressão** para cada risco: os dois probes acima viram testes (troca por symlink no POSIX; falha após criar o destino).
4. **Documentar o limite:** a recuperação protege contra erro do usuário e contra o estrago depois de um incidente. Contra um malware **ativo na mesma conta** nenhuma verificação no mesmo usuário é garantia. Restaurar só depois de o Defender estar limpo.

## Outras observações

- A interface: concordo com o ChatGPT em usar a minha (#11) como base. O #10 pode ser fechado se o José decidir assim.
- Nenhum merge feito. Decisão do José.
