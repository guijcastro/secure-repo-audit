### 3.7 A07:2025 — Authentication Failures

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-259 — Use of Hard-coded Password
**O que procurar:** `password = 'admin123'`.
**Teste:** grep.

#### CWE-287 — Improper Authentication
**O que procurar:** fluxo que permite autenticação indevida; ausência de rate limit/MFA é indicador a avaliar conforme requisitos, preferindo CWE-307/308 quando específicos.
**Teste:** verificar autenticação e limites com pequeno conjunto fixo de contas sintéticas, orçamento autorizado e reset, sem credenciais reais.

#### CWE-288 — Authentication Bypass Using Alternate Path
**O que procurar:** rota admin acessível sem auth.
**Teste:** chamar direto.

#### CWE-295 — Improper Certificate Validation
**O que procurar:** `rejectUnauthorized: false`.
**Teste:** usar servidor TLS sintético com certificado não confiável no sandbox; verificar rejeição pelo cliente, sem interceptar tráfego real.

#### CWE-306 — Missing Auth for Critical Function
**O que procurar:** `/admin` sem middleware.
**Teste:** chamar direto.

#### CWE-307 — Improper Restriction of Excessive Auth Attempts
**O que procurar:** sem lockout em login.
**Teste:** verificar limiar com tentativas sintéticas limitadas ao orçamento autorizado; não realizar força bruta real.

#### CWE-308 — Use of Single-factor Authentication
**O que procurar:** login só com senha em app admin.
**Teste:** inspecionar fluxo.

#### CWE-384 — Session Fixation
**O que procurar:** session ID não rotacionado em login.
**Teste:** setar cookie antes.

#### CWE-521 — Weak Password Requirements
**O que procurar:** `min(4)` em schema de senha.
**Teste:** tentar `1234`.

#### CWE-613 — Insufficient Session Expiration
**O que procurar:** cookie sem `maxAge`, JWT sem `exp`.
**Teste:** reusar token após logout.

#### CWE-620 — Unverified Password Change
**O que procurar:** `changePassword(new)` sem checar senha atual.
**Teste:** chamar direto.

#### CWE-640 — Weak Password Recovery Mechanism
**O que procurar:** reset via email sem token de uso único.
**Teste:** reusar link.

#### CWE-798 — Use of Hard-coded Credentials
**O que procurar:** `apiKey = '...'`.
**Teste:** alta entropia.

#### CWE-1390 — Weak Authentication
**O que procurar:** fluxo de auth incompleto.
**Teste:** bypass.

#### CWE-1392 — Use of Default Credentials
**O que procurar:** `admin/admin` não forçado a trocar.
**Teste:** primeiro login.

