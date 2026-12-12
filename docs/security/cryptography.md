# Criptografia e Crypto Vault
Proposta para revisão, sem implementação. Proteger somente cópias de arquivos explicitamente selecionados pelo usuário; nunca criptografar automaticamente pastas inteiras, apagar originais ou armazenar credenciais. Usar biblioteca auditada e formatos versionados.

| Primitiva | Aplicação |
|---|---|
| AES-256-GCM | AEAD para cópias de tamanho limitado; nonce único por chave |
| XChaCha20-Poly1305 secretstream (libsodium) | AEAD em fluxo para arquivos grandes; verificar tag final e ordem |
| SHA-256 | Impressões digitais de integridade; não é criptografia |
| HMAC-SHA-256 | Autenticação de registros com chave separada; não garante completude |
| Argon2id | Derivação de chave de recuperação baseada em senha, salt aleatório e parâmetros calibrados |
| DPAPI (escopo usuário) | Proteção local de chave de nível superior |
| TPM/CNG | Chave não exportável, quando disponível; verificar capacidades |
| Ed25519 | Assinatura de regras/manifestos de atualização |

## Envelope e recuperação
- Cada cópia usa chave de dados aleatória gerada por CSPRNG. Envolver a chave com mecanismo de nível superior padronizado e autenticado. Separar chaves por finalidade.
- Cabeçalho contém versão, identificador de algoritmo, parâmetros limitados e identificador de chave; autenticar metadados relevantes como AAD. Não gravar chaves nem segredos em logs.
- Evitar reutilização de nonce, implementações caseiras, algoritmos obsoletos, senhas fixas e criptografia sem autenticação.
- Preservar original. Gravar em destino novo por operação explícita, usando arquivo temporário exclusivo e finalização atômica sem sobrescrever. Validar autenticação antes de publicar restauração; para streaming, validar tag final e limpar temporários em falhas. Limitar tamanhos, paths e recursos.
- Recuperação deve sobreviver à perda do perfil Windows somente se o usuário configurar e testar um mecanismo de recuperação separado. DPAPI não protege contra todos os processos da mesma conta e não substitui backup.
- Criptografia não protege arquivos enquanto abertos. BitLocker é proteção de disco em repouso, não barreira contra ransomware na sessão.

## Critérios mínimos
Revisar biblioteca/licença, testes de round-trip em arquivos fictícios, corrupção, truncamento, senha/chave incorreta, disco cheio, interrupção, repetição de nonce, perda de chave e restauração em perfil diferente. Não promover o cofre a uso real antes de revisão independente e recuperação demonstrada.
