### 3.6 A06:2025 — Insecure Design

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-73 — External Control of File Name or Path
**O que procurar:** uso direto de path do usuário.
**Teste:** traversal.

#### CWE-183 — Permissive List of Allowed Inputs
**O que procurar:** regex frouxa.
**Teste:** bypass.

#### CWE-209 — Error Message with Sensitive Info
**O que procurar:** `catch(e) { res.send(e.stack) }`.
**Teste:** provocar erro.

#### CWE-256 — Plaintext Storage of Password
**O que procurar:** senha sem hash em DB.
**Teste:** inspecionar insert.

#### CWE-257 — Storing Passwords in Recoverable Format
**O que procurar:** `encrypt(password)` reversível.
**Teste:** inspecionar decript.

#### CWE-269 — Improper Privilege Management
**O que procurar:** roles mal definidos.
**Teste:** escalar privilégio.

#### CWE-280 — Improper Handling of Insufficient Permissions
**O que procurar:** falha aberta quando permissão negada.
**Teste:** remover permissão e verificar comportamento.

#### CWE-311 — Missing Encryption of Sensitive Data
**O que procurar:** dados sensíveis sem proteção criptográfica requerida pelo modelo de ameaça; considerar criptografia de disco, coluna, transporte e acesso.
**Teste:** inspecionar schema.

#### CWE-312 — Cleartext Storage of Sensitive Information
**O que procurar:** localStorage com token, DB com CPF em claro.
**Teste:** inspecionar.

#### CWE-362 — Race Condition
**O que procurar:** `if (!exists) create()` sem lock.
**Teste:** execuções paralelas.

#### CWE-434 — Unrestricted Upload of File with Dangerous Type
**O que procurar:** upload sem validação de extensão/MIME.
**Teste:** enviar `.html` com script.

#### CWE-501 — Trust Boundary Violation
**O que procurar:** `req.body.userId` para auth.
**Teste:** trocar `userId`.

#### CWE-522 — Insufficiently Protected Credentials
**O que procurar:** credenciais em texto claro.
**Teste:** inspecionar storage.

#### CWE-525 — Web Browser Cache with Sensitive Info
**O que procurar:** `Cache-Control` ausente em resposta com PII.
**Teste:** inspecionar header.

#### CWE-598 — Use of GET with Sensitive Query String
**O que procurar:** `?token=...` em link de reset.
**Teste:** inspecionar URL.

#### CWE-602 — Client-Side Enforcement of Server-Side Security
**O que procurar:** validação só em JS.
**Teste:** chamar API direto.

#### CWE-693 — Protection Mechanism Failure
**O que procurar:** CSP, SameSite, HSTS ausentes.
**Teste:** inspecionar headers.

#### CWE-799 — Improper Control of Interaction Frequency
**O que procurar:** sem rate limit em login/otp.
**Teste:** verificar limite com fixture e orçamento pequeno explícito, sem tráfego real.

#### CWE-807 — Reliance on Untrusted Inputs in Security Decision
**O que procurar:** `if (req.headers['x-forwarded-for'] === '10.')`.
**Teste:** spoof header.

#### CWE-840 — Business Logic Errors
**O que procurar:** fluxo de negócio pulável.
**Teste:** chamar etapa final direto.

#### CWE-841 — Improper Enforcement of Behavioral Workflow
**O que procurar:** etapa de pagamento pulável.
**Teste:** chamar direto.

#### CWE-1021 — Clickjacking
**O que procurar:** `X-Frame-Options` ausente, CSP `frame-ancestors` ausente.
**Teste:** iframe do endpoint em HTML local.

#### CWE-1173 — Improper Use of Validation Framework
**O que procurar:** schema com `passthrough()` em input.
**Teste:** enviar campo extra.

