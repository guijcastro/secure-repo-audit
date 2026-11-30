### 3.2 A02:2025 — Security Misconfiguration

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-2 — Environmental Security Flaws
**O que procurar:** configuração dependente de ambiente sem validação.
**Teste:** inspecionar defaults.

#### CWE-15 — External Control of System Setting
**O que procurar:** `process.env.X` controlado por input.
**Teste:** injetar env via header.

#### CWE-16 — Configuration
**O que procurar:** configuração efetiva insegura; `helmet()` ausente e `cors({origin:true})` são indicadores, não provas.
**Teste:** inspecionar headers.

#### CWE-260 — Password in Configuration File
**O que procurar:** `.env` commitado, `config.json` com senha.
**Teste:** scanner de histórico com saída redigida antes de exposição ao agente; não imprimir diff com valores reais.

#### CWE-315 — Cleartext Storage in Cookie
**O que procurar:** `res.cookie(name, value)` sem `secure: true`.
**Teste:** inspecionar `Set-Cookie`.

#### CWE-489 — Active Debug Code
**O que procurar:** `DEBUG=true`, `app.set('env', 'development')`.
**Teste:** provocar erro com dados sintéticos e verificar exposição indevida de informação protegida.

#### CWE-526 — Exposure Through Environmental Variables
**O que procurar:** `NEXT_PUBLIC_*`, `VITE_*` com segredos.
**Teste:** buscar em bundle cliente.

#### CWE-541 — Inclusion of Sensitive Information in Source
**O que procurar:** comentários com senhas, JSDoc com chaves.
**Teste:** grep de `//.*password`.

#### CWE-547 — Hard-coded Security-relevant Constants
**O que procurar:** `const SECRET = '...'`.
**Teste:** alta entropia.

#### CWE-611 — XXE
**O que procurar:** `xml2js`, `fast-xml-parser` sem `processEntities: false`.
**Teste:** enviar `<!ENTITY` com payload.

#### CWE-614 — Sensitive Cookie Without Secure Attribute
**O que procurar:** `res.cookie` sem `secure`.
**Teste:** inspecionar `Set-Cookie`.

#### CWE-756 — Missing Custom Error Page
**O que procurar:** `res.status(404).send(err.stack)`.
**Teste:** forçar 404/500.

#### CWE-776 — XML Entity Expansion (Billion Laughs)
**O que procurar:** parser XML sem `maxEntityCount`.
**Teste:** inspecionar limites de expansão; quando permitido, usar fixture pequena e limites rígidos, sem provocar exaustão.

#### CWE-942 — Permissive CORS
**O que procurar:** `Access-Control-Allow-Origin: *` com `credentials: true`,
reflexão de `Origin`.
**Teste:** usar origem sintética distinta e verificar política efetiva e leitura de resposta protegida em navegador isolado; header isolado é indicador. Wildcard com credenciais é bloqueado por navegadores conformes, não confirma vazamento.

#### CWE-1004 — Sensitive Cookie Without HttpOnly
**O que procurar:** `res.cookie` sem `httpOnly`.
**Teste:** verificar Set-Cookie e comportamento de navegador isolado com cookie sintético sensível; mock não comprova semântica.

#### CWE-1174 — ASP.NET Misconfiguration: Improper Model Validation
**O que procurar:** configuração e validação de modelos ASP.NET; se stack ausente, `not_applicable`; se presente sem capacidade, `coverage_gap`.
**Teste:** verificar configuração efetiva e rejeição de dados inválidos em fixture autorizada.

