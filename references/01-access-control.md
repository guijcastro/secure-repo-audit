### 3.1 A01:2025 — Broken Access Control

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-22 — Path Traversal
**O que procurar:** `fs.readFile`, `res.sendFile`, `path.join` com input do
usuário; `..` em parâmetros.
**Teste:** usar fixture com arquivo-canário fora da raiz lógica permitida, mas dentro do sandbox; confirmar acesso indevido ou violação de fronteira com evidência.

#### CWE-23 — Relative Path Traversal
**O que procurar:** `..\` em paths Windows; concatenação sem `path.resolve`.
**Teste:** mesmo do CWE-22 com separadores Windows.

#### CWE-35 — Path Traversal via `.../...//`
**O que procurar:** normalização incompleta que aceita `....//`.
**Teste:** verificar normalização de separadores e segmentos repetidos com arquivo-canário isolado, conforme §1.2.

#### CWE-36 — Absolute Path Traversal
**O que procurar:** uso direto de `req.params.path` sem prefixo de raiz.
**Teste:** usar caminho absoluto de fixture privada do sandbox e verificar se a raiz lógica é respeitada.

#### CWE-59 — Link Following
**O que procurar:** abertura de arquivo sem `O_NOFOLLOW`; `fs.realpath`
ausente antes de read/write.
**Teste:** criar symlink somente em cópia descartável apontando para fixture fora da raiz lógica, dentro do sandbox; verificar se é seguido indevidamente.

#### CWE-200 — Exposure of Sensitive Information
**O que procurar:** respostas de erro com stack, `process.env` em response,
`__dirname` em mensagens.
**Teste:** provocar erro e inspecionar body.

#### CWE-201 — Insertion of Sensitive Information Into Sent Data
**O que procurar:** `...user` em serialização, campos extras em DTO.
**Teste:** chamar endpoint e verificar se `password`, `token` ou `secret`
aparecem no payload.

#### CWE-219 — Storage of File with Sensitive Data Under Web Root
**O que procurar:** upload para `public/`, `static/`, `dist/`.
**Teste:** usar arquivo sintético classificado como privado e verificar acesso não autorizado; HTTP 200 isolado não comprova exposição.

#### CWE-264 — Permissions, Privileges, Access Controls (categoria histórica; não mapear achados a este ID)
**O que procurar:** `chmod 777`, IAM `*`, Firebase rules `allow: if true`.
**Teste:** revisar configuração declarada.

#### CWE-275 — Permission Issues (categoria histórica; não mapear achados a este ID)
**O que procurar:** role checks ausentes em rotas administrativas.
**Teste:** acessar `/admin/*` com usuário comum.

#### CWE-276 — Incorrect Default Permissions
**O que procurar:** `umask` não definido; arquivos criados com 0666.
**Teste:** inspecionar permissões de arquivo gerado pelo serviço.

#### CWE-284 — Improper Access Control
**O que procurar:** rotas sem middleware de autorização.
**Teste:** requisição sem token.

#### CWE-285 — Improper Authorization
**O que procurar:** verificação de role só no client; `isAdmin` derivado de
localStorage.
**Teste:** chamar API direto sem passar pela UI.

#### CWE-352 — CSRF
**O que procurar:** POST/PUT/DELETE sem token, `SameSite=None`, métodos
`GET` para ações de estado.
**Teste:** enviar requisição cross-origin com cookies e verificar se a ação
é executada. Verificar as três defesas separadamente: token, validação do
token, e `SameSite` do cookie.

#### CWE-359 — Exposure of Private Personal Information
**O que procurar:** PII em logs, respostas, URLs.
**Teste:** inspecionar logs e URLs.

#### CWE-377 — Insecure Temporary File
**O que procurar:** `os.tmpdir()` sem `mkdtemp`; `/tmp/` hardcoded.
**Teste:** verificar se o nome do arquivo temporário é previsível.

#### CWE-402 — Transmission of Private Resources into a New Sphere
**O que procurar:** envio de dados internos para analytics ou terceiros.
**Teste:** inspecionar payloads de telemetria.

#### CWE-425 — Direct Request (Forced Browsing)
**O que procurar:** rotas sem proteção por middleware global.
**Teste:** acessar rota sem passar pelo fluxo esperado.

#### CWE-441 — Unintended Proxy (classe relacionada a SSRF; preferir CWE-918 para SSRF comprovada)
**O que procurar:** `fetch(req.body.url)`, `axios.get(req.query.url)`.
**Teste:** usar serviço sintético explicitamente permitido no sandbox, com fixture de destino proibido pela política simulada; confirmar acesso indevido observado pelo serviço, sem consultar metadata ou serviços reais.

#### CWE-497 — Exposure of Sensitive System Information
**O que procurar:** `process.version`, `os.platform()` em resposta.
**Teste:** chamar endpoint de saúde.

#### CWE-538 — File and Directory Information Exposure
**O que procurar:** listagem de diretório habilitada.
**Teste:** requisitar `/` de pasta servida.

#### CWE-540 — Source Code in Deployed Package
**O que procurar:** `*.map` referenciado em bundle de produção.
**Teste:** verificar em fixture/build autorizado se o mapa revela material que deveria ser privado; disponibilidade isolada não comprova vulnerabilidade.

#### CWE-548 — Directory Listing
**O que procurar:** `serve-index`, `express.static` sem `index: false`.
**Teste:** acessar diretório sem index.

#### CWE-552 — Files or Directories Accessible to External Parties
**O que procurar:** `.git/`, `.env`, `node_modules/` servidos.
**Teste:** requisitar fixture `.env` sintética em instância isolada; não coletar conteúdo sensível real.

#### CWE-566 — Authorization Bypass Through User-Controlled SQL Primary Key
**O que procurar:** `WHERE id = $1` sem `AND user_id = $2`.
**Teste:** trocar `id` entre duas contas sintéticas e verificar violação de política.

#### CWE-601 — Open Redirect
**O que procurar:** `res.redirect(req.query.*)`, `location.href = params.*`.
**Teste:** enviar URL-canário sintética, sem seguir redirecionamento externo e verificar `Location`.

#### CWE-639 — IDOR
**O que procurar:** `findById(params.id)` sem checagem de ownership.
**Teste:** comparar recursos de duas contas sintéticas e verificar violação de ownership.

#### CWE-668 — Exposure of Resource to Wrong Sphere
**O que procurar:** arquivos servidos fora do escopo.
**Teste:** acessar via HTTP.

#### CWE-706 — Use of Incorrectly-Resolved Name or Reference
**O que procurar:** `require(dynamic)` sem allowlist.
**Teste:** injetar path.

#### CWE-862 — Missing Authorization
**O que procurar:** rota sem `authorize()`.
**Teste:** chamar sem token.

#### CWE-863 — Incorrect Authorization
**O que procurar:** `if (user.role !== 'admin')` invertido.
**Teste:** chamar como user.

#### CWE-913 — Improper Control of Dynamically-Managed Code Resources
**O que procurar:** `import(dynamic)`, `require(dynamic)`.
**Teste:** injetar módulo.

#### CWE-922 — Insecure Storage of Sensitive Information
**O que procurar:** PII em localStorage/sessionStorage.
**Teste:** inspecionar storage.

#### CWE-1275 — Sensitive Cookie Without SameSite
**O que procurar:** `cookie.sameSite` ausente.
**Teste:** inspecionar `Set-Cookie`.

