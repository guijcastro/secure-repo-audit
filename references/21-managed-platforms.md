### 3.22 Plataformas gerenciadas e ambientes de implantação

A segurança de aplicações hospedadas em plataformas gerenciadas depende da composição entre o código, o serviço de implantação, os recursos associados e a configuração efetiva. Este perfil complementa §3.16, §3.17 e os demais checks do catálogo. Não substitui as verificações de autorização, cadeia de suprimentos, banco de dados, APIs, regras de negócio ou isolamento entre organizações.

#### Ativação e inventário

Detecte plataformas por arquivos, dependências, configuração de integração contínua, referências a serviços, documentação autorizada, artefatos e fluxos de dados. O nome de uma biblioteca, domínio padrão ou marca da ferramenta de geração, isoladamente, é um indicador e não comprova a implantação. Considere monorepos, aplicações com múltiplos provedores, ambientes de prévia e serviços sem código próprio no repositório. Registre as plataformas identificadas em `scope.profiles_active` e os alvos em `targets`, com evidência e origem. Separe projeto, ambiente, implantação, serviço, recurso, função, rota, identidade e propriedade de segurança conforme a unidade check × alvo.

| Plataforma | Indicadores candidatos (não exaustivos) |
|---|---|
| Vercel | `vercel.json`, `.vercel/project.json`, dependências do SDK, configuração de deploy e domínios `vercel.app` |
| Render | `render.yaml`, `render.yml`, configuração de Blueprint e referências a `onrender.com` |
| Netlify | `netlify.toml`, `_redirects`, `_headers`, diretórios de funções, `netlify.app` |
| Railway | `railway.json`, `railway.toml`, referências `RAILWAY_*` e `railway.app` |
| Cloudflare | `wrangler.toml`, `wrangler.json`, `wrangler.jsonc`, bindings, Workers/Pages e domínios `workers.dev`/`pages.dev` |
| Firebase | `firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`, SDK Firebase/Admin e emuladores |
| Supabase | `supabase/config.toml`, migrations, funções, SDK e referências de projeto |
| Neon | Driver ou SDK Neon, configuração PostgreSQL e referências a `neon.tech` (somente metadados redigidos) |
| AWS Amplify | `amplify.yml`, `amplify/`, `amplify_outputs.json`, `aws-exports.js` e SDK Amplify |
| Fly.io | `fly.toml`, referências ao Fly Proxy, Machines e domínios `fly.dev` |
| Replit | `.replit`, `replit.nix`, metadados de publicação e referências de serviços |
| Lovable | Metadados de projeto, `.lovable/` quando presente, integração de publicação, Lovable Cloud ou Supabase identificado |
| Bolt | `.bolt/` quando presente, metadados de projeto, Bolt Cloud, Bolt Database ou backend efetivo identificado |

Os checks DEP aplicam-se a cada plataforma gerenciada identificada, conforme a propriedade e os recursos envolvidos. Os checks específicos são ativados por plataforma e superfície. Os checks XPL aplicam-se a relações efetivas entre provedores e ambientes, não apenas à coexistência de nomes de fornecedores no repositório. Para outro provedor, use DEP, XPL e OTH-01 conforme aplicabilidade; aprofunde com o protocolo de expansão da §4, mantendo a pesquisa externa sujeita à Fase 7.

A ausência comprovada de uma plataforma ou superfície permite `not_applicable`, com justificativa. Quando a implantação ou a tecnologia não puder ser determinada, registre aplicabilidade `unknown` e lacuna; quando o recurso existe, mas falta acesso ou capacidade, registre `coverage_gap`. Não use ausência de arquivo local como evidência de ausência de configuração no provedor. Inclua todos os IDs canônicos no plano, inclusive os inativos justificados.

#### Evidências e limites de execução

- Diferencie a configuração declarada no snapshot, a configuração efetiva informada em exportação autorizada, a configuração administrativa observada e o comportamento observado em ambiente autorizado. Identifique a origem, ambiente, momento, identidade do recurso, vínculo com o snapshot e limitações. Uma exportação desatualizada não comprova o estado atual. Registre `deployment_not_observed` como categoria de lacuna quando a propriedade aplicável depende de estado efetivo não observado. Uma conclusão sobre configuração local não equivale à conclusão sobre implantação.
- A auditoria local não requer conta, credencial, CLI, SDK administrativo nem acesso ao painel do provedor. Prefira análise do repositório e evidências redigidas fornecidas pelo responsável. Qualquer consulta remota administrativa deve ser somente leitura, de escopo e destino explicitamente autorizados, por ferramenta confiável e com controle de saída anterior ao modelo (§1). Não conceda permissões, não altere regras, não execute deploy, não dispare hooks/jobs, não crie recursos, não solicite nem teste credenciais reais. Não faça scans ou testes ativos contra serviços externos. Os testes dinâmicos deste módulo são locais e sintéticos, sujeitos ao modelo de confiança e isolamento da Fase 6. Sem acesso autorizado, continue as verificações locais e registre a lacuna, sem presumir ausência de vulnerabilidade.
- Separe identificadores públicos intencionais de segredos e credenciais privilegiadas. Não inclua valores de variáveis, tokens, URLs com credenciais, dados pessoais ou detalhes privados desnecessários em consultas externas, planos, relatórios ou logs.
- Aplique a política de responsabilidade compartilhada: não atribua ao código uma falha da infraestrutura do fornecedor sem evidência; não considere que o uso de serviço gerenciado elimina obrigações de autorização, proteção dos dados ou configuração do aplicativo. Recursos opcionais e diferenças de plano não são vulnerabilidades por si: avalie a propriedade exigida e os controles compensatórios.

#### Verificações e critérios

Cada linha descreve uma hipótese, não uma vulnerabilidade confirmada. Para cada propriedade aplicável, delimite o alvo, a regra autorizada, a configuração efetiva necessária, o caso de violação, o controle permitido e os caminhos a cobrir. As famílias indicadas no índice são candidatas: materialize o oráculo conforme §3.20–3.21, congelando os parâmetros antes da execução. Para verificações compostas, use unidades separadas por alvo e propriedade, ou um oráculo customizado que cubra todos os casos. `not_detected` exige evidência e escopo concluído; nenhum teste, configuração desconhecida, controle não verificado ou comportamento simulado insuficiente para a propriedade real permite conclusão negativa sobre ela. Se uma falha for comprovada, registre o achado com evidência local/redigida e impacto contextual; os CWEs abaixo são candidatos a verificar em fontes oficiais, e não mapeamento automático. O símbolo — indica que o check de inventário não possui CWE pré-atribuída.

#### Transversal

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| DEP-01 | Inventário de implantações e ambientes | Reconciliar projeto, serviço, domínio, branch, estágio, commit e artefato publicado com inventário autorizado; configuração ausente não prova ausência de serviço. Divergência material entre inventário autorizado e observado exige lacuna ou achado fundamentado. | — |
| DEP-02 | Acesso administrativo e tokens de implantação | Comparar matriz de papéis, contas de serviço, tokens, escopos e expiração com operações necessárias; identificar permissão efetiva excessiva sobre recurso delimitado. Não obter valores de tokens. | 269/732 |
| DEP-03 | Segregação de produção, homologação e prévias | Relacionar cada ambiente a contas, bases, filas e credenciais por identificadores redigidos; confirmar violação somente se ambiente menos confiável alcança recurso reservado sem autorização. | 668/863 |
| DEP-04 | Exposição de segredos na compilação e distribuição | Rastrear variável sensível do cofre ao build, artefato, HTML, JS, source map e log; usar canário sintético e controle de identificador intencionalmente público. Confirmar somente passagem de dado protegido por fronteira não autorizada. | 526/200/532 |
| DEP-05 | Domínios, origens alternativas e acesso direto | Inventariar domínio personalizado, padrão do provedor, prévias e origem direta; comparar controles exigidos por rota e identidade. Não sondar hosts descobertos sem autorização; confirmar apenas acesso indevido demonstrado. | 288/862 |
| DEP-06 | Promoção de artefatos e integrações Git | Revisar branch autorizada, identidade de deploy, regras de aprovação, integração de PR, build hooks e proveniência do artefato. Controle permitido deve promover só o artefato aprovado; evento não autorizado não pode publicar. | 494/829/862 |
| DEP-07 | Logs, observabilidade e retenção | Mapear logs de build/runtime, traces, drains e destinatários; comparar matriz de acesso, retenção e campos sensíveis. Verificar canários e eventos de segurança em fixture sem exportar conteúdo real. | 532/778 |
| DEP-08 | Limites, custos e dependências externas | Revisar quotas e limites por operação, identidade e ambiente, timeout, concorrência e política de falha. Em fixture limitada, comparar operação válida e excesso; não executar carga no provedor. | 400/799 |
| DEP-09 | Armazenamento, cópias e recuperação | Inventariar objetos, volumes, backups, exportações e permissões; confrontar política de acesso e retenção e evidência de restauração autorizada. Ausência de evidência de recuperação é lacuna, não prova de perda. | 200/732 |
| DEP-10 | Domínios, DNS e TLS | Reconciliar titularidade, aliases, registros DNS e destino TLS com inventário fornecido; não reivindicar domínios ou recursos órfãos. Confirmar somente violação de política demonstrada por evidência autorizada. | 295/346 |

#### Vercel

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| VER-01 | Proteção de prévias e URLs de implantação | Comparar Deployment Protection, exceções, domínios e políticas por ambiente; identificar se prévia com dados restritos tem acesso anônimo efetivo em evidência autorizada. | 862/668 |
| VER-02 | Variáveis e configuração por ambiente | Revisar configuração de Development, Preview e Production, prefixos públicos do framework, `vercel.json`, build e funções; confirmar fluxo de segredo para destino público ou ambiente indevido. | 526/200 |
| VER-03 | Middleware, rewrites e funções | Relacionar `vercel.json`, middleware, rotas, funções e Server Actions; verificar política no ponto final, inclusive caminhos alternativos. Em fixture, usuário permitido obtém recurso e usuário não autorizado não. | 288/862 |
| VER-04 | Cache CDN, ISR e SSR | Examinar `Cache-Control`, regras de cache e chaves de variação por identidade; verificar duas sessões sintéticas e conteúdo público. Confirmar quando resposta privada é reutilizada fora da identidade autorizada. | 525/668 |
| VER-05 | Cron, webhooks e endpoints internos | Identificar cron e funções acionáveis por HTTP; revisar verificação de identidade/segredo no servidor, escopo e efeitos. Comparar evento sintético autorizado e evento não autorizado sem chamar tarefas reais. | 306/345 |
| VER-06 | Integrações de build e identidade de runtime | Revisar escopos Git e integrações, identidade federada quando utilizada, e acesso a recursos externos por função; confirmar operação indevida somente com política e evidência de permissão efetiva. | 269/829 |

#### Render

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| REN-01 | Blueprint e divergência de configuração | Revisar `render.yaml`, tipos de serviço, ambiente e exportação redigida da configuração efetiva; diferenças não autorizadas que ampliem acesso sustentam achado. Ausência de configuração efetiva é lacuna. | 668 |
| REN-02 | Serviços públicos, privados e rede interna | Relacionar web services, private services, workers, banco, portas e regras de acesso; confrontar política de exposição. Endereço interno não substitui autenticação entre serviços. | 284/668 |
| REN-03 | Grupos de variáveis, arquivos secretos e prévias | Relacionar `envVars`, `fromGroup`, `fromService`, `fromDatabase` e `previewValue` quando presentes; confirmar acesso a credencial ou recurso de produção por consumidor não autorizado. | 526/668 |
| REN-04 | Workers, cron e comandos de implantação | Revisar identidade, argumentos, entradas e privilégios de tarefas, comandos de build/start e hooks; comparar execução sintética permitida e tentativa fora da política sem disparar jobs. | 269/78 |
| REN-05 | Persistência, banco gerenciado e restauração | Verificar discos, credenciais de banco, rede, papéis e separação entre serviços; usar exportações de configuração redigidas e fixture descartável, sem conexão a banco real. | 732/269 |
| REN-06 | Deploy hooks e logs de serviço | Identificar como hooks são protegidos, integrações e destinos de logs; demonstrar que acionadores não autorizados não promovem artefatos nem recebem dados sensíveis. Não chamar hooks reais. | 345/532 |

#### Netlify

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| NET-01 | Configuração e precedência | Revisar `netlify.toml`, `_redirects`, `_headers`, contexto de deploy e configuração autorizada do painel; determinar regras efetivas e efeitos de sobrescrita. Sem dados efetivos, concluir apenas sobre declaração local. | 693 |
| NET-02 | Variáveis de build, funções e prévias | Rastrear escopos e contextos de variáveis até artefatos e funções; verificar PRs não confiáveis, valores de produção em prévias e exposição no navegador com canários. | 526/200 |
| NET-03 | Deploy Previews e branch deploys | Confrontar proteção de acesso e dados usados em prévias, domínios alternativos e política de publicação; verificar evidência autorizada de acesso a conteúdo restrito. | 862/668 |
| NET-04 | Functions e Edge Functions | Mapear rotas de função, autenticação, identidade e autorização no handler; em fixture validar ação permitida e recusa de chamada direta não autorizada. | 306/862 |
| NET-05 | Redirecionamentos, proxies e cabeçalhos | Comparar ordem de regras e destinos, reescritas, métodos, headers e controles de origem; testar fixture local com destinos sintéticos, sem acessar serviços externos. | 601/918/942 |
| NET-06 | Forms, webhooks e cache | Quando presentes, revisar coleta de dados, validação, controle de frequência, destinatários e cache privado; separar alvos por propriedade e exigir evidência de efeito indevido. | 359/799/525 |

#### Railway

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| RAI-01 | Configuração de serviço | Revisar `railway.json`, `railway.toml`, comandos e configurações efetivas autorizadas; detectar divergência de política de serviço, não presumir que arquivo descreve tudo. | 693 |
| RAI-02 | Redes privadas e exposição pública | Relacionar domínios públicos, proxy TCP, endereços privados, portas e serviços; comparar exposição efetiva com matriz autorizada. Não considerar rede privada como autorização de aplicação. | 668/284 |
| RAI-03 | Variáveis compartilhadas e referências | Revisar metadados de variáveis por serviço e ambiente, referências cruzadas e credenciais de produção; confirmar conexão ou fluxo indevido por evidência redigida. | 526/668 |
| RAI-04 | Ambientes e duplicação de recursos | Relacionar ambientes de teste, produção e PR a serviços, volumes e bancos; comparar identidade de cada recurso e política de acesso, sem criar cópias. | 668/863 |
| RAI-05 | Contas, tokens e automação de deploy | Comparar escopos de tokens, permissões de projeto e integração Git com operações autorizadas; verificar proveniência e aprovação de deploy sem executar publicação. | 269/862 |

#### Cloudflare

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| CLF-01 | Workers, Pages e configuração Wrangler | Revisar `wrangler.toml`, `wrangler.json`, `wrangler.jsonc`, configuração por ambiente e rotas; comparar recursos e fronteiras esperados com exportação autorizada. | 668 |
| CLF-02 | Secrets, bindings e exposição de dados | Inventariar bindings de KV, R2, D1, Durable Objects, serviços e secrets, sem valores; verificar privilégios, origem e fluxo até resposta/log. Não presumir que variável declarada é pública. | 526/269 |
| CLF-03 | Prévias e recursos de produção | Relacionar Workers/Pages previews, domínios e bindings de prévia à política; confirmar vínculo indevido a recurso de produção ou acesso não autorizado em evidência de configuração. | 668/863 |
| CLF-04 | Rotas de Workers e identidade de origem | Comparar Cloudflare Access, rotas, regras e acesso à origem, quando aplicável; revisar validação de identidade no serviço final, sem tentar contornar controles reais. | 288/862 |
| CLF-05 | Cache e transformação de requisições | Revisar Cache API, regras e variação por identidade; comparar duas sessões sintéticas e controle público. Confirmar apenas reutilização de conteúdo privado ou transformação que viole política. | 525/668 |
| CLF-06 | Armazenamento e URLs de objetos | Examinar permissões R2, acesso público, assinaturas e autorização de objetos; usar objetos sintéticos para comparar leitura autorizada e não autorizada, sem acessar bucket real. | 639/732 |
| CLF-07 | Workers, filas e consumo | Revisar identidade de produtores/consumidores, limites, retries e isolamento; em fixture verificar recusa de evento indevido e efeito único de evento autorizado. | 345/400/841 |

#### Firebase

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| FIR-01 | Firestore Security Rules | Revisar `firestore.rules`, caminhos, condições e operações read/write por identidade e tenant; validar no emulador autorizado com dados sintéticos e casos permitidos/proibidos. | 862/863 |
| FIR-02 | Realtime Database e Storage Rules | Revisar `database.rules.json`, `storage.rules`, regras herdadas e validação de objetos; separar alvos por recurso e ação. Testar somente em emulador ou fixture descartável. | 862/434 |
| FIR-03 | Admin SDK e contas de serviço | Rastrear uso do Admin SDK e credenciais privilegiadas, IAM e autorização no backend; confirmar que chamadas de cliente não provocam operações administrativas não autorizadas. | 269/798 |
| FIR-04 | Auth, claims e App Check | Revisar validação de token, claims, associação de conta e enforcement de App Check quando exigido; App Check não substitui autorização. Testar identidades sintéticas e controles. | 287/863 |
| FIR-05 | Hosting e Cloud Functions | Revisar `firebase.json`, rewrites, funções HTTP/callable, segredos e ambientes; testar política por função e rota em fixture, não disparar função implantada. | 306/526 |
| FIR-06 | Projeto e configuração pública | Distinguir Firebase API key de credencial privilegiada; verificar project IDs, ambientes, restrições de APIs quando aplicáveis e acesso governado por Rules/IAM. Não classificar chave pública por si como segredo. | 200/668 |

#### Supabase

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| SUP-01 | Edge Functions e identidade | Revisar `supabase/config.toml`, configuração de JWT, validação de identidade e autorização em cada função; confirmar efeitos proibidos com identidades sintéticas, inclusive funções que legitimamente não exigem JWT. | 287/862 |
| SUP-02 | Realtime e canais privados | Comparar publicação, políticas de canal e identidade com regras de tenant; verificar em fixture se assinante recebe somente eventos e dados autorizados. | 863/359 |
| SUP-03 | Storage e URLs assinadas | Revisar políticas de `storage.objects`, buckets públicos, ownership, expiração e operações de upload/list/download; verificar caso permitido e objeto sintético de outro tenant. | 639/732 |
| SUP-04 | Chaves e privilégios entre ambientes | Distinguir `anon`/publishable de `service_role`/secret, rastrear SDK cliente/servidor e projeto por ambiente. Confirmar exposição de chave privilegiada por fluxo redigido, sem validar credencial real. | 526/798 |
| SUP-05 | RPC, views e fronteira da Data API | Relacionar schemas expostos, grants, funções privilegiadas, views e RLS efetiva; comparar política por operação e role no banco descartável. Não concluir proteção somente por RLS em uma tabela. | 269/863 |
| SUP-06 | Auth, redirects e configurações de projeto | Revisar callbacks permitidos, autenticação, políticas de cadastro, configuração efetiva e logs; validar contexto sintético, sem enviar emails ou disparar fluxos reais. | 287/601 |

#### Neon

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| NEO-01 | Branches e cópias de dados | Reconciliar branch pai, dados copiados, ambiente, titularidade e acesso; verificar que prévias não herdam dados protegidos sem autorização. Não criar branches nem copiar dados reais. | 668/359 |
| NEO-02 | Credenciais, papéis e conexões | Revisar metadados de conexão direta/pooler, TLS, papéis runtime/migration e privilégios PostgreSQL; comparar matriz de operações em fixture. Nunca reproduzir DSNs. | 269/319 |
| NEO-03 | Rede e proteção de branches | Confrontar recursos de proteção e IP allowlist disponíveis no plano com requisitos efetivos e configuração autorizada; ausência de recurso opcional não é falha por si. | 284/732 |
| NEO-04 | API keys, integração e automação | Revisar escopos de credenciais do plano de controle, integração de prévias e permissões de criação/remoção de branches; confirmar apenas capacidade indevida demonstrada por política e grants. | 269/862 |

#### AWS Amplify

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| AMP-01 | Build e variáveis de ambiente | Revisar `amplify.yml`, ambientes, variáveis de build, SSR e artefatos; comprovar ausência de segredos em conteúdo distribuído mediante fluxo e canários sintéticos. | 526/200 |
| AMP-02 | IAM e papéis de serviço | Comparar role de build, compute SSR e backend, trust policies e escopo de recursos com operações autorizadas; evidenciar excesso de permissão específico, sem assumir role real. | 269/732 |
| AMP-03 | Branches, prévias e ambientes | Relacionar branches, apps e recursos de backend, proteção de acesso e configuração de build; comparar fronteiras de dados e credenciais de cada ambiente. | 668/863 |
| AMP-04 | Cognito, APIs e autorização de dados | Revisar regras de acesso em recursos de backend, Cognito e GraphQL/REST quando presentes; validar papéis e claims em fixture sem consultar recursos AWS. | 287/862 |
| AMP-05 | Storage, funções e rotas | Verificar regras de acesso S3, funções, redirects e exposição do runtime quando aplicável; separar alvos por propriedade e comparar operações permitidas/proibidas. | 732/862 |

#### Fly.io

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| FLY-01 | Configuração Fly e portas | Revisar `fly.toml`, `http_service`, `services`, `internal_port`, grupos de processo e endereços autorizados; confirmar exposição efetiva somente com evidência de rede fornecida. | 668/284 |
| FLY-02 | Rede privada e proxy | Relacionar 6PN, Flycast, IPs públicos e privados e política de autenticação entre apps; revisar fronteiras e acesso direto sem sondar endereços. | 288/862 |
| FLY-03 | Secrets e ambientes | Revisar `[env]`, metadados de secrets, apps e credenciais de build/runtime; rastrear segredos até logs ou artefatos com canários e separar produção/teste. | 526/668 |
| FLY-04 | Volumes, banco e identidade de processos | Comparar mounts, papéis, acesso por máquina/processo e política de backup; validar operações sobre recursos sintéticos, sem modificar volumes. | 269/732 |

#### Replit

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| REP-01 | Configuração de publicação e visibilidade | Revisar `.replit`, tipo de deployment, diretório publicado e configuração de acesso autorizada; comparar visibilidade real informada com política de privacidade. | 668/862 |
| REP-02 | Secrets de desenvolvimento e publicação | Comparar metadados de secrets, variáveis de build e runtime, projetos e destinatários; identificar fluxo de credencial protegida até bundle ou log, sem exportar valores. | 526/532 |
| REP-03 | Banco, autenticação e ambientes | Verificar identidade de banco e provedor de autenticação, segregação desenvolvimento/produção e papéis; testar somente com dados sintéticos e autorização local. | 668/863 |
| REP-04 | Colaboração, tokens e tarefas | Comparar acesso de colaboradores e tokens de implantação, comandos e scheduled deployments com política; demonstrar excesso de permissão ou efeito indevido sem executar tarefas remotas. | 269/862 |

#### Lovable

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| LOV-01 | Backend gerado e autorização real | Identificar backend efetivo (Lovable Cloud, Supabase ou outro), schema, regras de acesso e funções; verificar autorização no servidor por identidade sintética, não inferir backend pela autoria. | 602/862 |
| LOV-02 | Segredos e integrações | Rastrear chaves de conectores e APIs, variáveis de build e funções de servidor; verificar se segredos permanecem fora do navegador e do código exportado. | 526/798 |
| LOV-03 | Projeto, publicação e sincronização Git | Comparar compartilhamento do projeto, acesso ao site publicado, prévias e integrações Git com política; não confundir visibilidade do projeto com visibilidade do aplicativo. | 668/862 |
| LOV-04 | Configuração gerada e estado implantado | Confrontar migrations, políticas, funções e configuração exportada com evidência efetiva autorizada; alterações geradas ou scanner interno sem evidência não confirmam correção nem ausência de falha. | 693/863 |

#### Bolt

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| BLT-01 | Backend efetivo e autorização | Identificar Bolt Database, Supabase ou outro backend, tabelas, políticas e funções; comparar autorização por identidade e objeto em fixture local. Não presumir RLS ou sua ausência pela ferramenta de geração. | 602/862 |
| BLT-02 | Secrets e funções de servidor | Revisar integração de secrets, variáveis públicas e funções; rastrear dados protegidos até sinks e bundle, utilizando canário sintético. | 526/798 |
| BLT-03 | Publicação, domínios e colaboração | Comparar visibilidade do projeto e do aplicativo, domínios, acesso de colaboradores e integrações de publicação; confirmar somente divergência de acesso demonstrada. | 668/862 |
| BLT-04 | Persistência, autenticação e migrações | Verificar backend efetivo, isolamento de dados, autenticação, migrações e configuração autorizada; controles de interface não substituem autorização no servidor. | 863/668 |

#### Entre provedores

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| XPL-01 | Identidade entre front-end, API e banco | Mapear emissor, audiência, claims, papéis e validação em cada salto; comparar sessão sintética autorizada e identidade sem permissão no ponto final. Não confiar somente em CORS ou rede privada. | 287/862 |
| XPL-02 | Credenciais e relações de confiança | Mapear pares consumidor/recurso, ambientes e privilégios, incluindo chaves de serviço e contas de integração; confirmar quebra de isolamento por política efetiva e fluxo de dados redigido. | 269/668 |
| XPL-03 | Domínios, proxies, cookies e CORS | Mapear domínios de produção/prévia, upstream, regras de origem, cookies e redirecionamentos; verificar em fixture se origens e sessões fora da política não acessam dados protegidos. | 942/352/1275 |
| XPL-04 | Cache e dados entre fronteiras | Seguir respostas autenticadas do backend ao proxy/CDN e navegador; comparar identidades sintéticas, chave de cache, TTL e invalidação; confirmar reutilização indevida de dado protegido. | 525/668 |
| XPL-05 | Eventos e webhooks entre serviços | Mapear origem, destino, autenticação, assinatura, replay e idempotência de eventos; mensagens sintéticas inválidas não devem alterar estado, e mensagens válidas seguem regra documentada. | 345/294/841 |
| XPL-06 | Continuidade, revogação e incidentes | Relacionar falhas de provedores, retries, rotação/revogação, correlação de eventos e recuperação; testar em simulação local que falhas não removem autorização nem repetem efeitos sensíveis. | 755/613 |

#### Outros provedores

| ID | Superfície e hipótese | Verificação e oráculo candidato | CWE candidato |
|---|---|---|---|
| OTH-01 | Plataforma gerenciada não catalogada | Identificar superfícies equivalentes e documentação oficial aplicável; aplicar DEP e XPL quando pertinentes e propor checks específicos conforme §4. Não declarar cobertura específica pela mera aplicação do perfil transversal. | 693 |

#### Correlação arquitetural e pesquisa externa

Na Fase 5, represente as dependências e fluxos entre plataformas em `architecture` e, quando sustentadas pelas evidências, as relações entre achados em `relationships`. Uma configuração permissiva em um serviço pode ter efeito diferente quando existe autorização no serviço seguinte; não eleve impacto pela mera combinação de hipóteses. Separe o que o front-end distribui ao navegador, o que o servidor recebe e valida, o que a identidade da integração permite e o que a camada de dados efetivamente autoriza. Compare ambientes e recursos associados, incluindo serviços acessíveis por domínios alternativos, funções e tarefas sem interface gráfica.

Na Fase 7, quando autorizada, pesquise avisos de segurança, CVEs, mudanças de comportamento, configurações descontinuadas e novas classes de risco do provedor e do runtime identificado. Use nomes públicos de tecnologias e versões, ano corrente e fontes classificadas, sem enviar dados do projeto. A documentação oficial descreve capacidades e requisitos, não comprova a configuração do alvo. Falhas de consulta e ausência de evidência efetiva permanecem lacunas. Qualquer expansão de testes segue §4 e não altera o núcleo nem a política de isolamento.

#### Referências oficiais de consulta

As páginas a seguir são referências para interpretação dos recursos de cada plataforma. Consulte a versão vigente quando autorizado e registre `source_url`, `source_type: official`, `retrieved_at` e versão/data quando disponível. Não presuma que os recursos existem em todos os planos ou ambientes. As verificações não constituem auditoria dos provedores em si.

| Plataforma | Documentação oficial |
|---|---|
| Vercel | [Deployment Protection](https://vercel.com/docs/deployment-protection), [Environment Variables](https://vercel.com/docs/environment-variables), [Project Settings](https://vercel.com/docs/project-configuration/project-settings) |
| Render | [Blueprint YAML Reference](https://render.com/docs/blueprint-spec), [Private Services](https://render.com/docs/private-services), [Environment Variables](https://render.com/docs/configure-environment-variables) |
| Netlify | [File-based configuration](https://docs.netlify.com/build/configure-builds/file-based-configuration/), [Environment variables](https://docs.netlify.com/build/environment-variables/overview/), [Deploy overview](https://docs.netlify.com/deploy/deploy-overview/) |
| Railway | [Private Networking](https://docs.railway.com/networking/private-networking), [Public Networking](https://docs.railway.com/networking/public-networking), [Best Practices](https://docs.railway.com/platform/best-practices) |
| Cloudflare | [Workers previews](https://developers.cloudflare.com/workers/previews/), [Secrets](https://developers.cloudflare.com/workers/configuration/secrets/) |
| Firebase | [Security checklist](https://firebase.google.com/support/guides/security-checklist), [Security Rules](https://firebase.google.com/docs/rules), [App Check](https://firebase.google.com/docs/app-check) |
| Supabase | [Product security](https://supabase.com/docs/guides/security/product-security), [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security), [Edge Function Secrets](https://supabase.com/docs/guides/functions/secrets) |
| Neon | [Manage branches](https://neon.com/docs/manage/branches), [Security](https://neon.com/security) |
| AWS Amplify | [IAM](https://docs.aws.amazon.com/amplify/latest/userguide/security-iam.html), [Environment variables](https://docs.aws.amazon.com/amplify/latest/userguide/environment-variables.html), [SSR runtime](https://docs.aws.amazon.com/amplify/latest/userguide/ssr-environment-variables.html) |
| Fly.io | [App configuration](https://docs.fly.io/reference/configuration), [Networking](https://fly.io/networking/) |
| Replit | [Configuration](https://docs.replit.com/pt/references/project-setup/configuration), [Private Deployments](https://docs.replit.com/pt/references/publishing/private-deployments), [Shared responsibility](https://docs.replit.com/pt/references/security/shared-responsibility-model) |
| Lovable | [Security overview](https://docs.lovable.dev/features/security) |
| Bolt | [Introduction](https://support.bolt.new/building/intro-bolt), [Secrets](https://support.bolt.new/bolt-cloud/database/secrets), [Database settings](https://support.bolt.new/cloud/database/advanced) |
