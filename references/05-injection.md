### 3.5 A05:2025 — Injection

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-20 — Improper Input Validation
**O que procurar:** entrada sem validação adequada, incluindo handlers sem schema aparente (`zod`, `joi`); considerar validação manual e middleware.
**Teste:** enviar tipo errado.

#### CWE-74 — Injection (agregador)
**O que procurar:** qualquer concatenação de input em interpretador.
**Teste:** definir hipótese e oráculo específicos ao interpretador; não confirmar por payload genérico.

#### CWE-77 — Command Injection
**O que procurar:** `exec(req.body.*)`, `spawn(cmd, {shell:true})`.
**Teste:** fixture de executor instrumentado, verificar se entrada altera operação autorizada, sem comandos reais do host.

#### CWE-78 — OS Command Injection
**O que procurar:** `child_process.exec` com template.
**Teste:** usar executor instrumentado ou canário inofensivo em sandbox, verificar controle indevido do comando.

#### CWE-79 — XSS
**O que procurar:** ver §3.11 (45 técnicas client-side) e §3.15.
**Teste:** ver matriz dinâmica.

#### CWE-88 — Argument Injection
**O que procurar:** `spawn(cmd, [user_input])` com `--` não prefixado.
**Teste:** injetar flag.

#### CWE-89 — SQL Injection
**O que procurar:** template literal em SQL, `query(string_concat)`.
**Teste:** `' OR 1=1--`.

#### CWE-90 — LDAP Injection
**O que procurar:** `ldapjs` com concatenação.
**Teste:** `*)(uid=*`.

#### CWE-91 — XML Injection
**O que procurar:** `xmlbuilder` com input.
**Teste:** injetar tag.

#### CWE-93 — CRLF Injection
**O que procurar:** header com input sem strip `\r\n`.
**Teste:** `%0d%0aSet-Cookie:`.

#### CWE-94 — Code Injection
**O que procurar:** `eval`, `new Function`.
**Teste:** injetar `1+1`.

#### CWE-95 — Eval Injection
**O que procurar:** `eval(user_input)`, `Function(user_input)`.
**Teste:** idem.

#### CWE-113 — HTTP Response Splitting
**O que procurar:** header com input não sanitizado.
**Teste:** `%0d%0a`.

#### CWE-116 — Improper Encoding or Escaping of Output
**O que procurar:** `innerHTML` sem escape.
**Teste:** injetar `<script>`.

#### CWE-117 — Improper Output Neutralization for Logs
**O que procurar:** `console.log(user_input)` com `\n`.
**Teste:** injetar `\n[fake]`.

#### CWE-138 — Improper Neutralization of Special Elements
**O que procurar:** sanitização incompleta.
**Teste:** payload com caracteres especiais.

#### CWE-184 — Incomplete List of Disallowed Input
**O que procurar:** blocklist em vez de allowlist.
**Teste:** bypass com encoding.

#### CWE-470 — Unsafe Reflection
**O que procurar:** `obj[user_key]()`.
**Teste:** injetar `constructor`.

#### CWE-471 — Modification of Assumed-Immutable Data
**O que procurar:** `Object.freeze` ausente em config crítica.
**Teste:** sobrescrever.

#### CWE-643 — XPath Injection
**O que procurar:** `xpath.select(string_concat)`.
**Teste:** `' or '1'='1`.

#### CWE-644 — Improper Neutralization of HTTP Headers
**O que procurar:** header com input.
**Teste:** CRLF.

#### CWE-917 — Expression Language Injection
**O que procurar:** `expr-eval`, `mathjs` com string.
**Teste:** injetar `1;constructor`.

#### CWE-943 — NoSQL Injection
**O que procurar:** `collection.find(req.body)`.
**Teste:** `{$ne: null}`.

#### CWE-1236 — CSV Injection
**O que procurar:** `csv.stringify(user_input)` sem prefix `'`.
**Teste:** injetar `=cmd`.

#### CWE-1336 — Template Injection
**O que procurar:** `Handlebars.compile(user_input)`, `ejs.render(user_input)`.
**Teste:** `{{7*7}}`.

