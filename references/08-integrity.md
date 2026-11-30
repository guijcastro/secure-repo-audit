### 3.8 A08:2025 — Software or Data Integrity Failures

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-345 — Insufficient Verification of Data Authenticity
**O que procurar:** dados cuja autenticidade é necessária mas não verificada; assinatura não é obrigatória para todo JSON.
**Teste:** alterar body.

#### CWE-346 — Origin Validation Error
**O que procurar:** `postMessage` sem check `event.origin`.
**Teste:** enviar cross-origin.

#### CWE-347 — Improper Verification of Cryptographic Signature
**O que procurar:** `jwt.decode` sem verify.
**Teste:** verificar rejeição de token sintético sem assinatura válida conforme contrato.

#### CWE-494 — Download of Code Without Integrity Check
**O que procurar:** script externo sem SRI.
**Teste:** inspecionar HTML.

#### CWE-502 — Deserialization of Untrusted Data
**O que procurar:** `eval` de JSON parseado, `serialize-javascript` com `unsafe`.
**Teste:** `{"__proto__":{...}}`.

#### CWE-565 — Reliance on Cookies without Validation
**O que procurar:** cookie usado para decisão sem assinatura.
**Teste:** alterar valor.

#### CWE-784 — Reliance on Cookies without Validation in Security Decision
**O que procurar:** `if (cookie.isAdmin)`.
**Teste:** setar cookie.

#### CWE-829 — Inclusion of Functionality from Untrusted Control Sphere
**O que procurar:** `<script src="http://cdn">` sem SRI.
**Teste:** inspecionar HTML.

#### CWE-830 — Inclusion of Web Functionality from Untrusted Source
**O que procurar:** `<script src="https://cdn...">` sem `integrity`.
**Teste:** inspecionar HTML.

#### CWE-1104 — Use of Unmaintained Third Party Components
**O que procurar:** dependência sem update.
**Teste:** verificar metadados e política de manutenção via fonte autorizada.

#### CWE-1357 — Reliance on Insufficiently Trustworthy Component
**O que procurar:** fork não auditado.
**Teste:** diff.

