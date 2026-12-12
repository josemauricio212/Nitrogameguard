# Distribuição alpha
`py -3 installer/build_alpha.py NitroGameGuard-alpha.zip` gera ZIP de fonte e SHA-256 a partir do commit, não executável assinado.
`py -3 installer/install_alpha.py NitroGameGuard-alpha.zip HASH C:\NitroGuardAlpha` instala arquivos em uma pasta nova explícita, sem privilégios elevados, sem iniciar o programa ou alterar configurações. Obtenha o hash de uma fonte confiável separada; hash não autentica o editor.
Python 3.11+ com Tk é necessário; Git para gerar o pacote. Para remover, encerre o programa e apague a pasta explicitamente; dados locais do usuário permanecem. Não use em computadores de terceiros até auditoria e validação. Instalador assinado, publicação autenticada, atualização e serviço nativo permanecem pendentes.
