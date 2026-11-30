### 3.10 A10:2025 — Mishandling of Exceptional Conditions

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-248 — Uncaught Exception
**O que procurar:** `async` sem `try/catch`, `await` sem `.catch`.
**Teste:** forçar rejeição.

#### CWE-252 — Unchecked Return Value
**O que procurar:** `await fetch(...)` sem check `res.ok`.
**Teste:** forçar 500.

#### CWE-369 — Divide By Zero
**O que procurar:** `a / b` com `b` de input.
**Teste:** enviar `0`.

#### CWE-390 — Detection of Error Condition Without Action
**O que procurar:** `catch {}`.
**Teste:** forçar erro e verificar se prossegue.

#### CWE-391 — Unchecked Error Condition
**O que procurar:** `catch(e) {}` sem rethrow.
**Teste:** idem.

#### CWE-393 — Return of Wrong Status Code
**O que procurar:** `res.status(200).json({error})`.
**Teste:** forçar erro.

#### CWE-703 — Improper Check or Handling of Exceptional Conditions
**O que procurar:** ausência de tratamento.
**Teste:** forçar.

#### CWE-754 — Improper Check for Unusual Conditions
**O que procurar:** ausência de `null` check antes de `.foo`.
**Teste:** enviar `null`.

#### CWE-755 — Improper Handling of Exceptional Conditions
**O que procurar:** `try { await operation() } catch { /* silent */ }`.
**Teste:** forçar erro.

