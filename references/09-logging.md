### 3.9 A09:2025 — Security Logging and Alerting Failures

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-117 — Improper Output Neutralization for Logs
**O que procurar:** `console.log(req.*)` com input.
**Teste:** injetar `\n[ERROR]`.

#### CWE-223 — Omission of Security-relevant Information
**O que procurar:** login/logout sem log.
**Teste:** inspecionar log de auth.

#### CWE-532 — Insertion of Sensitive Information into Log File
**O que procurar:** `console.log(password)`, `logger.info(req.body)`.
**Teste:** inspecionar log.

#### CWE-778 — Insufficient Logging
**O que procurar:** endpoints de estado sem log.
**Teste:** auditar fluxo.

