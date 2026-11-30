### 3.16 Perfis tecnológicos condicionais (back-end, dados e front-end)

Ative cada perfil pela presença de tecnologia ou superfície, não por suposição. Identifique componente, versão, configuração e alvos; cada linha é um check independente a expandir por alvo. Os CWEs sugeridos são candidatos, não mapeamentos verificados. Para cada linha, aplique a regra transversal e registre testes estáticos/dinâmicos separados. Se não houver tecnologia, registre `not_applicable`; se houver e não houver capacidade, `coverage_gap`.

| ID | Superfície e hipótese | Verificação e oráculo | CWE candidato |
|---|---|---|---|
| PY-01 | FastAPI/Starlette: rotas sem dependência de autenticação/autorização | Inventariar rotas, dependências globais/router/endpoint e exceções; comparar identidade anônima e roles sintéticas com política declarada | 306/862 |
| PY-02 | Pydantic: campos extras, DTO permissivo, mass assignment | Confrontar schema de entrada e persistência; fixture com campo reservado não pode alterar estado protegido | 915 |
| PY-03 | Serialização e response models | Comparar contrato de saída com campos sensíveis sintéticos; verificar filtragem em erros e respostas alternativas | 201/359 |
| PY-04 | ORM/SQL e filtros dinâmicos | Seguir entrada até query parametrizada, identificadores e autorização; validar isolamento em banco descartável | 89/639 |
| PY-05 | Subprocessos, templates, arquivos e deserialização | Revisar sinks Python e origem dos dados; usar canário instrumentado, sem execução externa | 78/1336/22/502 |
| PY-06 | Middleware, CORS, cookies, proxy e debug | Avaliar configuração efetiva e ordem de middleware, inclusive erros; testar políticas com fixture | 942/614/489 |
| PY-07 | Background tasks, Celery, asyncio e dependências | Verificar contexto de identidade/tenant, retry, limites e exceptions; comparar estado antes/depois | 362/755/862 |
| PY-08 | Upload, streaming e parsing | Verificar limites por tamanho/tipo, nomes, temporários, conteúdo ativo e limpeza em fixture | 434/400/377 |
| PY-09 | Python packaging | Avaliar resolução, hashes, índices, build backends e dependências transitivas; não executar build hooks sem gate | 829/494/1395 |
| WEB-01 | React/Next/Vite: fronteira server/client, SSR e hydration | Rastrear serialização e variáveis de ambiente até bundle; fixture privada não deve aparecer no HTML/JS | 200/526 |
| WEB-02 | Server actions, loaders e rotas do framework | Validar autorização no servidor independente da UI; identidade comum não executa ação privilegiada | 602/862 |
| WEB-03 | Cache SSR/CDN e service workers | Verificar chaves de cache, Vary, identidade, invalidação e dados privados entre contas sintéticas | 525/668 |
| WEB-04 | React/Vue/Svelte e Markdown | Analisar sinks, sanitização contextual, URLs e componentes de terceiros; execução de canário requer browser isolado | 79 |
| WEB-05 | Persistência offline e armazenamento browser | Examinar IndexedDB, local/session storage, cache, logout e limpeza; classificar sensibilidade e ameaça | 922/613 |
| DB-01 | PostgreSQL: roles e privilégios | Inventariar grants, role inheritance, PUBLIC, owner, superuser e privilégios futuros; comparar matriz de acesso real em fixture | 269/276 |
| DB-02 | RLS e bypass | Verificar ENABLE/FORCE, policies por SELECT/INSERT/UPDATE/DELETE, USING/WITH CHECK, owner/BYPASSRLS e conexões reais da aplicação simulada | 284/863 |
| DB-03 | Funções privilegiadas e search_path | Revisar SECURITY DEFINER, owner, grants EXECUTE, schema qualificado e caminho de busca; função não deve ampliar acesso indevido | 269/427 |
| DB-04 | Restrições e consistência de dados | Verificar constraints, FKs, unicidade, integridade referencial e transações de invariantes sensíveis | 362/841 |
| DB-05 | Credenciais e exposição de DB | Verificar conexões, TLS, secrets, interfaces e segregação de roles de migration/runtime; sem conectar a DB real | 319/522 |
| DB-06 | Dados sensíveis e ciclo de vida | Avaliar backups, logs, exports, retenção, acesso e criptografia conforme ameaça; texto claro em coluna isoladamente não comprova falha | 312/532/359 |
| SB-01 | Supabase: service role/secret keys no cliente | Rastrear chaves privilegiadas até bundle/HTML; distinguir chave publishable/anon de credencial privilegiada, verificar RLS | 798/526 |
| SB-02 | Supabase: acesso PostgREST/GraphQL | Verificar schemas expostos, grants, políticas e roles anon/authenticated; matriz de operações entre tenants sintéticos | 862/639 |
| SB-03 | Supabase Storage | Revisar buckets públicos, policies por operação, signed URLs, paths e ownership; verificar objetos sintéticos privados | 552/863 |
| SB-04 | Supabase RPC/Edge Functions | Revisar auth, claims, SECURITY DEFINER, service-role e autorização por recurso | 269/862 |
| SB-05 | Supabase Auth e Realtime | Verificar sessão, revogação conforme contrato, policies de canais, identidade e isolamento de eventos | 613/863 |
| TEN-01 | Multi-tenancy: acesso horizontal/vertical | Construir matriz ator × tenant × recurso × ação, incluindo listagem, exportação, pesquisa, bulk e jobs; negar cruzamento não autorizado | 639/862 |
| TEN-02 | Tenant derivado de input | Seguir origem de tenant_id em rotas, claims, consultas, caches e filas; identidade não pode ser redefinida por campo não confiável | 807/501 |
| TEN-03 | Isolamento fora do banco principal | Verificar caches, objetos, embeddings, filas, relatórios, logs e notificações; nenhum canário de A acessível a B | 668/359 |

