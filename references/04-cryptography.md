### 3.4 A04:2025 — Cryptographic Failures

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-261 — Weak Encoding for Password
**O que procurar:** `btoa(password)`, `Buffer.from(pwd).toString('base64')`.
**Teste:** inspecionar storage redigido e confirmar se senha é apenas codificada, não protegida.

#### CWE-319 — Cleartext Transmission of Sensitive Information
**O que procurar:** `http://` em endpoints com auth.
**Teste:** inspecionar URL base.

#### CWE-321 — Use of Hard-coded Cryptographic Key
**O que procurar:** `const KEY = '...'`, `secret: '...'` em JWT.
**Teste:** alta entropia.

#### CWE-323 — Reusing a Nonce
**O que procurar:** `iv = Buffer.alloc(16)` fixo.
**Teste:** inspecionar chamadas crypto.

#### CWE-326 — Inadequate Encryption Strength
**O que procurar:** algoritmo, tamanho de chave ou parâmetros incompatíveis com requisitos aplicáveis, como RSA-1024 em novos usos que exijam força superior. AES-128 não é fraqueza por si só.
**Teste:** inspecionar `createCipheriv`.

#### CWE-327 — Broken or Risky Crypto Algorithm
**O que procurar:** `DES`, `RC4`, `MD5`, `SHA1` para senha.
**Teste:** `createHash('md5')`.

#### CWE-328 — Use of Weak Hash
**O que procurar:** `sha1(`, `md5(`.
**Teste:** idem.

#### CWE-330 — Use of Insufficiently Random Values
**O que procurar:** `Math.random()` em token.
**Teste:** verificar fonte de aleatoriedade, requisitos de imprevisibilidade, seed e uso do valor. Amostragem isolada não demonstra segurança criptográfica.

#### CWE-338 — Use of Cryptographically Weak PRNG
**O que procurar:** `Math.random`, `random.*` não-cripto.
**Teste:** verificar fonte de aleatoriedade e uso de segurança, não apenas amostras.

#### CWE-340 — Generation of Predictable Numbers or Identifiers
**O que procurar:** `id = ++counter`, UUID v1.
**Teste:** gerar múltiplos.

#### CWE-347 — Improper Verification of Cryptographic Signature
**O que procurar:** `jwt.decode` sem `jwt.verify`.
**Teste:** verificar rejeição de token sintético sem assinatura válida conforme contrato.

#### CWE-759 — Use of One-Way Hash Without Salt
**O que procurar:** `sha256(password)` puro.
**Teste:** inspecionar hashing.

#### CWE-760 — Use of a One-Way Hash with Predictable Salt
**O que procurar:** `salt = 'static'`.
**Teste:** idem.

#### CWE-916 — Password Hash With Insufficient Computational Effort
**O que procurar:** parâmetros bcrypt/scrypt abaixo do requisito aplicável, considerando biblioteca, custo e política.
**Teste:** inspecionar parâmetros.

#### CWE-1204 — Generation of Weak Initialization Vector
**O que procurar:** IV previsível.
**Teste:** inspecionar geração.

#### CWE-1240 — Use of a Cryptographic Primitive with a Risky Implementation
**O que procurar:** implementação criptográfica própria, não revisada ou com risco demonstrável. Preservar verificação de PRNG em auth/token sob CWE-338.
**Teste:** inspecionar implementação, biblioteca e requisitos; verificar geração de session IDs sob CWE-338; não inferir fraqueza apenas pela origem da biblioteca.

