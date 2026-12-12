# Anticorpos do NitroGameGuard

Catálogo das técnicas reais usadas para esconder malware em arquivos e do "anticorpo" (regra de inspeção estática) que o NitroGameGuard aplica a cada download. Código: `nitroguard/shields/antibodies.py`. Testes com amostras **sintéticas e inofensivas**: `tests/test_antibodies.py`.

> **Limite honesto.** Nenhum anticorpo prova que um arquivo é seguro. Eles procuram *sinais conhecidos*, sem executar nem extrair nada, e complementam o Microsoft Defender, que continua sendo a verificação principal. Malware novo, cifrado ou dentro de instaladores compilados pode passar.

## 1. Compactados (.zip, .rar)

| Técnica | Como funciona | Anticorpo | Nível |
| --- | --- | --- | --- |
| Fuga de caminho (*path traversal*) | Item com `..\..\` ou caminho absoluto grava fora da pasta escolhida, por exemplo na pasta **Inicializar** | `archive_path_traversal`, `archive_startup` | CRÍTICO |
| ADS no WinRAR (**CVE-2025-8088**) | RAR com fluxos alternativos NTFS (`STM`) cujo nome tem caminho relativo; o WinRAR ≤ 7.12 grava o malware onde o atacante quer. Explorado por vários grupos em 2025-2026 | RAR5: fluxo `STM` com fuga → `archive_path_traversal`; fluxo `STM` qualquer → `archive_ads` (ALTO). ZIP: nome com `:` → `archive_ads` | CRÍTICO / ALTO |
| Compactado dentro de compactado (**CVE-2025-0411**, 7-Zip < 24.09) | A camada interna perde a marca de "baixado da internet" (MotW) ao extrair | `archive_nested` | ATENÇÃO |
| Imagem de disco (.iso/.img/.vhd) | Ao montar, os arquivos internos podem perder a MotW | `archive_disk_image`, `disk_image` | ALTO |
| Atalho dentro do compactado | Jogo não vem como atalho; o atalho roda comandos | `archive_lnk` | ALTO |
| Scripts (.vbs/.js/.ps1/.hta) | Primeiro estágio de muitos carregadores | `archive_script` | ATENÇÃO |
| Senha / cabeçalhos cifrados | O antivírus não vê o conteúdo antes da extração | `archive_encrypted` | ATENÇÃO |
| DLL sideloading | `.exe` legítimo + DLL com nome de DLL do Windows (`version.dll`, `winmm.dll`…) na mesma pasta. Visto em repacks com **HijackLoader** | `archive_sideload` | ATENÇÃO (carregadores de mods usam os mesmos nomes) |
| Zip bomb | Expansão absurda que lota o disco | `archive_bomb` | ATENÇÃO |

## 2. Nome do arquivo

| Técnica | Anticorpo | Nível |
| --- | --- | --- |
| Dupla extensão (`filme.mp4.exe`) | `double_extension` | ALTO |
| Caractere RTLO (U+202E), que inverte o texto | `rtlo_name` | ALTO |
| Muitos espaços antes da extensão | `padded_name` | ALTO |

## 3. Atalhos (.lnk)

| Técnica | Anticorpo | Nível |
| --- | --- | --- |
| Argumentos escondidos por espaços ou caracteres invisíveis (**ZDI-CAN-25373 / CVE-2025-9491**; ~1.000 amostras de 11 grupos estatais e criminosos) | `lnk_hidden_args` (argumentos > 260 caracteres, ≥ 50 espaços seguidos ou caracteres de controle) | CRÍTICO |
| Atalho que chama PowerShell/cmd/mshta/rundll32… | `lnk_runs_interpreter` | ALTO |
| Qualquer atalho baixado | `lnk_present` | ATENÇÃO |

## 4. Programas (.exe/.dll) — só cabeçalhos

| Técnica | Anticorpo | Nível |
| --- | --- | --- |
| Vírus que infecta .exe (acrescenta seção no fim e desvia o início) | `pe_entry_last_section` | ALTO |
| Ponto de entrada fora de qualquer seção | `pe_entry_outside` | ALTO |
| Extensão de programa, mas não é PE | `pe_invalid` | ALTO |
| Seção gravável **e** executável (empacotadores/descompactação em memória) | `pe_wx_section` | ATENÇÃO |
| Dados anexados grandes (*overlay*: droppers e instaladores) | `pe_overlay` | INFO |

## 5. Scripts (.bat/.cmd/.ps1/.vbs/.js/.hta)

| Técnica | Anticorpo | Nível |
| --- | --- | --- |
| `Add-MpPreference -ExclusionPath` (o malware se esconde do Defender) | `script_defender_exclusion` | CRÍTICO |
| `Set-MpPreference -Disable… $true` | `script_defender_disable` | CRÍTICO |
| PowerShell `-EncodedCommand` | `script_encoded_powershell` | ALTO |
| Download (`DownloadString`, `iwr`, `curl`, `certutil -urlcache`, `bitsadmin`) | `script_download_exec` | ALTO |
| `IEX` / `Invoke-Expression` / `FromBase64String` | `script_invoke_expression` | ALTO |
| Persistência (`…\Run`, `schtasks /create`, pasta Startup) | `script_persistence_run` | ALTO |
| Abuso de programas do Windows (`mshta`, `regsvr32`, `rundll32`, `msbuild`, `installutil`) | `script_lolbin_proxy` | ALTO |

## O que os anticorpos NÃO cobrem (próximos passos)

- **Instaladores compilados** (Inno Setup, NSIS), usados por quase todos os repacks: o script fica dentro do .exe. A cobertura vem do Install Diff (antes/depois) e do Defender.
- **RAR4 e .7z**: os cabeçalhos não são lidos (aparece como INFO ou sem achados).
- **RAR5**: validado com arquivos montados à mão, **não com o WinRAR real**. Falta testar com um .rar gerado pelo WinRAR.
- **Conteúdo cifrado, malware novo e técnicas em memória** (module stomping, process doppelgänging): apenas o comportamento em execução e o Defender pegam isso.
- **Entropia, assinaturas YARA e reputação de hash**: ainda não implementados; exigem revisão de dependências.

## Fontes

- ESET — CVE-2025-8088 no WinRAR: https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/
- Google Threat Intelligence — exploração ampla da CVE-2025-8088 (jan/2026): https://cloud.google.com/blog/topics/threat-intelligence/exploiting-critical-winrar-vulnerability
- NVD / Kaspersky — CVE-2025-0411 do 7-Zip: https://nvd.nist.gov/vuln/detail/cve-2025-0411 · https://www.kaspersky.com/blog/cve-2025-0411-motw-subvert/52907
- The Register — CVE-2025-9491 (atalhos .lnk): https://www.theregister.com/2025/12/04/microsoft_lnk_bug_fix/
- Security Affairs — ZDI-CAN-25373: https://securityaffairs.com/175569/apt/nation-state-actors-and-cybercrime-gangs-abuse-malicious-lnk-files-for-espionage-and-data-theft.html
- G DATA — HijackLoader por DLL sideloading em jogo baixado: https://blog.gdatasoftware.com/2026/02/38373-pivigames-spreads-hijackloader
- Malwarebytes — RenEngine em jogos piratas: https://www.malwarebytes.com/?p=421299
- Kaspersky Securelist — StaryDobry (repacks via torrent): https://securelist.com/starydobry-campaign-spreads-xmrig-miner-via-torrents/115509/
- MITRE ATT&CK T1574.001 (DLL): https://attack.mitre.org/techniques/T1574/001
