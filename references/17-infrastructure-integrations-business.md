### 3.17 Infraestrutura, integrações, identidade e regras de negócio

Aplique somente ao que estiver no snapshot ou em documentação/configuração autorizada. Declaração de IaC não prova estado implantado; sem acesso a ambiente real, marque `deployment_not_observed`. Não faça scans de rede externa nem aplique IaC.

| ID | Superfície e hipótese | Verificação e oráculo | CWE candidato |
|---|---|---|---|
| INF-01 | Docker/Compose: usuário, privilégios e capabilities | Revisar USER, privileged, cap_add, security_opt, PID/network namespace e rootless quando pertinente; privilégio além do necessário deve ter consequência demonstrável | 250/269 |
| INF-02 | Volumes e sockets | Examinar mounts, Docker socket, paths sensíveis e permissões; não montar host para testar | 276/668 |
| INF-03 | Imagens e build | Revisar tags/digests, origem, multi-stage, secrets em layers e SBOM; não puxar imagens sem autorização | 494/526/1395 |
| INF-04 | Portas e rede de serviços | Conferir bindings, redes, firewall declarado, DB e painel administrativo; diferenciar exposição declarada de observada | 668/284 |
| INF-05 | Recursos e saúde | Verificar quotas, limites de processo, healthchecks, restart e dependências de serviço; falha de disponibilidade exige contexto | 400/755 |
| INF-06 | Nginx/reverse proxy: fronteiras de confiança | Examinar proxies confiáveis, headers de identidade/IP, roteamento e acesso direto ao upstream; validar política na fixture | 807/862 |
| INF-07 | Nginx: TLS, redirects, cache, tamanho | Revisar configuração efetiva, certificados, path mapping, métodos, cache privado e limites; não inferir TLS real de configuração | 319/22/525/400 |
| INF-08 | Kubernetes/IaC e cloud IAM | Revisar RBAC, service accounts, network policies, secrets, bucket/IAM grants e workloads; sem aplicar mudanças ou consultar produção | 269/276/732 |
| INF-09 | Backup e recuperação | Revisar criptografia, retenção, acesso e evidência de restore em fixture; ausência de teste de restore é lacuna | 311/693 |
| CI-01 | Pipelines e PRs não confiáveis | Avaliar permissões do token, eventos de PR, segregação de jobs e fluxo de secrets; não disparar pipeline | 269/829 |
| CI-02 | Actions/plugins e artefatos | Verificar origem, referências imutáveis quando exigidas, integridade, assinatura e promoção de artefatos | 494/829 |
| CI-03 | Logs e cache de CI | Rastrear variáveis, artefatos, cache e masking; nenhum segredo sintético deve ser acessível fora do escopo | 532/200 |
| CI-04 | Gates e segregação de deploy | Verificar aprovação, revisão, branch protection declarada, proveniência, rollback e segregação de credenciais | 862/693 |
| INT-01 | Webhooks e callbacks | Verificar assinatura do corpo original, origem lógica, timestamp, replay e comparação segura; usar remetente e mensagens sintéticos | 345/294/347 |
| INT-02 | Idempotência, duplicação e ordem | Verificar efeitos únicos e consistência diante de duplicatas/reordenação em fixture, sem transações reais | 362/841 |
| INT-03 | Consumo de API externa | Validar schema, limites, TLS, redirecionamento, erros, timeout e trust boundary com serviço simulado | 20/295/918 |
| INT-04 | OAuth/OIDC e identidade federada | Revisar issuer/audience, state/nonce, PKCE quando aplicável, redirects registrados, rotação e associação de conta; IdP sintético | 287/346/347 |
| INT-05 | Filas, eventos e jobs | Verificar autenticação do produtor, autorização do consumidor, tenant, dedup, DLQ e tratamento de erro | 345/862/755 |
| BUS-01 | Workflow e transições de estado | Derivar máquina de estados e pré-condições do domínio; chamar operações sintéticas fora da sequência, verificando estado final e invariantes | 841 |
| BUS-02 | Corridas e TOCTOU | Identificar check/ação não atômicos; concorrência limitada e dados sintéticos não podem violar invariantes | 362/367 |
| BUS-03 | Limites de valor, quantidade e arredondamento | Verificar invariantes monetários/quantitativos, tipos, negativos e limites conforme regra documentada | 20/190 |
| BUS-04 | Fluxos sensíveis e abuso de recurso | Verificar quotas por identidade, tenant e operação; medir comportamento com orçamento limitado | 400/799 |
| BUS-05 | Aprovações e separação de funções | Verificar identidade do aprovador, autoaprovação, mudanças depois da aprovação, trilha e escopo | 862/841 |
| BUS-06 | Privacidade e ciclo de vida de dados | Rastrear finalidade declarada, acesso, exportação, minimização, retenção e exclusão; sem inferir conformidade legal | 359/212 |
| BUS-07 | Logging e alertas de segurança | Mapear eventos relevantes, ator, tenant, correlação, integridade, alertas e ausência de segredos; confirmar geração em fixture | 223/532/778 |

Quando regras de negócio não estiverem documentadas, registre invariantes como hipóteses e solicite validação humana; não declare vulnerabilidade com base em regra inventada. Para APIs, expanda API1–API10 por endpoint/método/role e propriedades, incluindo versões antigas, GraphQL, limites de paginação, contratos de schema e autorização em operações em lote. A matriz TEN e BUS complementa, não substitui, §3.12.

