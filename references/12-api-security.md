### 3.12 OWASP API Security Top 10 (2023 — versão atual)

A edição de 2023 é a referência fixada para este perfil. Verificar atualizações oficiais em execução autorizada, sem substituir silenciosamente a versão.

| ID | Risco | Teste |
|---|---|---|
| API1:2023 | Broken Object Level Authorization | Comparar acesso entre contas e recursos sintéticos com matriz de autorização |
| API2:2023 | Broken Authentication | JWT `alg:none`, tokens sem expiração, credential stuffing sem rate limit |
| API3:2023 | Broken Object Property Level Authorization | Enviar campos extras em `PATCH`/`POST` e verificar mass assignment |
| API4:2023 | Unrestricted Resource Consumption | Enviar payloads grandes, paginação sem limite, GraphQL depth attack |
| API5:2023 | Broken Function Level Authorization | Chamar endpoints administrativos com token de usuário comum |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | Automatizar fluxo de compra/reset sem rate limit |
| API7:2023 | Server Side Request Forgery | Requisição controlada para serviço-canário em rede simulada; avaliar política de destinos |
| API8:2023 | Security Misconfiguration | CORS, headers, verbos HTTP, TLS |
| API9:2023 | Improper Inventory Management | Endpoints antigos, versões beta, `/v1` sem auth |
| API10:2023 | Unsafe Consumption of APIs | Confiar em APIs de terceiros sem validação |

