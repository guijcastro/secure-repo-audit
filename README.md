# Auditoria de Segurança de Repositório

Protocolo de auditoria de segurança de código executado por agentes de inteligência artificial, com investigação em camadas, utilização de ferramentas especializadas, critérios de verificação e validação independente dos resultados.

O projeto foi desenvolvido para permitir que um agente de IA investigue um repositório local de maneira estruturada. A proposta é combinar a capacidade de interpretação do modelo com ferramentas de análise estática, varredura de segredos, identificação de dependências vulneráveis e testes dinâmicos, considerando as características da aplicação, sua arquitetura e os recursos disponíveis no ambiente.

A auditoria não se limita a identificar padrões potencialmente inseguros. Ela investiga as condições em que uma vulnerabilidade pode ocorrer, relaciona os achados às propriedades de segurança da aplicação e exige evidências para sustentar as conclusões. O que não puder ser investigado é registrado como lacuna de cobertura.

## Como funciona

O `SKILL.md` é a especificação que orienta o agente responsável pela auditoria. Ele estabelece as regras de investigação, os limites de execução, a metodologia, a utilização das referências técnicas e o formato dos resultados. O agente interpreta essa especificação, identifica as tecnologias utilizadas pelo repositório e seleciona as ferramentas disponíveis e autorizadas para realizar as verificações.

O projeto possui um catálogo de 471 entradas, distribuídas em 21 módulos de referência, e uma biblioteca de 16 famílias de oráculos reutilizáveis. Os módulos são consultados progressivamente, de acordo com as tecnologias e as superfícies de segurança identificadas. Todas as entradas canônicas precisam ser consideradas no planejamento, inclusive aquelas que não se aplicam ao repositório.

O módulo de plataformas gerenciadas acrescenta 84 verificações e um módulo de referência a esse catálogo, totalizando **471 entradas em 21 módulos de referência**, com as mesmas 16 famílias de oráculos.

```text
Repositório autorizado
        |
Inventário e análise da arquitetura
        |
Catálogo técnico + biblioteca de oráculos
        |
Planejamento e autorização humana
        |
Análise de código, ferramentas e testes
        |
Achados, evidências e lacunas
        |
Validação independente dos resultados
        |
Relatório JSON e apresentação HTML derivada
```

### Etapas da auditoria

| Fase | Investigação |
|---|---|
| 0 | Modelo de confiança, escopo, permissões e condições de execução. |
| 1 | Inventário de arquivos, tecnologias, componentes, dependências e materiais de software (SBOM). |
| 2 | Identificação de segredos no código, nos arquivos de configuração, no histórico Git e nos artefatos pertinentes. |
| 3 | Análise estática e semântica do código, com investigação de fluxos de dados, controles de segurança e requisitos aplicáveis. |
| 4 | Consulta de vulnerabilidades conhecidas nas dependências e análise da cadeia de suprimentos. |
| 5 | Investigação da alcançabilidade das dependências vulneráveis e das relações entre achados, ativos e fronteiras de confiança. |
| 6 | Verificação dinâmica de hipóteses priorizadas, exclusivamente em condições autorizadas e com isolamento verificado. |
| 7 | Investigação de vulnerabilidades e riscos emergentes em fontes externas atualizadas, com classificação das fontes, correlação com o repositório e registro de novas hipóteses de investigação, quando autorizada. |
| 8 | Consolidação, validação dos resultados, relatório e acompanhamento. |

Ao concluir a investigação inicial, o agente apresenta a cobertura alcançada, as limitações e eventuais propostas de aprofundamento. A decisão de expandir ou encerrar a auditoria pertence ao responsável humano.

## Pesquisa externa e atualização da superfície de investigação

O protocolo não restringe a auditoria ao conhecimento incorporado ao catálogo técnico, à data de treinamento do modelo de inteligência artificial ou às bases locais disponíveis no ambiente. A fase de pesquisa externa permite ampliar a investigação a partir de informações publicadas sobre vulnerabilidades e riscos emergentes, considerando as tecnologias, os componentes e as versões identificadas no repositório.

Essa investigação é distinta da consulta de CVEs da fase 4. Enquanto a fase 4 verifica vulnerabilidades conhecidas associadas aos componentes inventariados, a fase 7 pesquisa riscos emergentes e publicações posteriores à data de referência das bases locais, permitindo identificar hipóteses de segurança que ainda não estejam contempladas pelas verificações iniciais.

A pesquisa considera três grupos de fontes:

- **Oficiais:** organismos de segurança, autoridades responsáveis pela publicação de CVEs, mantenedores de tecnologias e normas técnicas.
- **Acadêmicas:** pesquisas de segurança revisadas por pares.
- **Jornalísticas:** veículos de referência que publiquem informações sobre vulnerabilidades e riscos emergentes.

As consultas utilizam o ano corrente, datas de publicação e versões das tecnologias investigadas. Cada consulta é registrada com as fontes utilizadas, endereço da publicação, classificação da fonte, data de recuperação, resultado e limitações. Publicações com mais de 12 meses recebem indicação de risco de desatualização e são avaliadas quanto à sua vigência, eventuais correções ou retirada. Informações jornalísticas e de fontes não classificadas exigem confirmação independente.

A descoberta de um risco publicado pode originar novas hipóteses de investigação sobre o código auditado. A existência de uma vulnerabilidade documentada externamente, entretanto, não comprova sua incidência naquele repositório. Essa incidência exige evidência local, obtida mediante nova verificação autorizada. As propostas de aprofundamento seguem o protocolo de expansão colaborativa e decisão humana.

Os resultados da pesquisa são registrados separadamente no relatório, com sua procedência preservada. A pesquisa externa amplia a investigação, sem substituir, rebaixar ou modificar as conclusões sustentadas pelas evidências do núcleo da auditoria. A indisponibilidade de fontes ou falha de consulta é registrada como lacuna de cobertura.

A fase é desativada por padrão e pode ser habilitada com `web_research.enabled: true`, mediante autorização de rede e tratamento de dados. A autorização para pesquisar fontes públicas não autoriza a transmissão de código privado, caminhos internos, credenciais, dados pessoais ou nomes de dependências privadas.

## O que é investigado

O catálogo utiliza como referências OWASP Top 10, OWASP API Security, OWASP para aplicações com modelos de linguagem e agentes, MITRE CWE e OWASP ASVS. As verificações abrangem controle de acesso, autenticação, sessões, criptografia, injeção, exposição de dados, cadeia de suprimentos, integridade, registros de segurança e tratamento de condições excepcionais.

Também estão contemplados padrões recorrentes em código gerado por inteligência artificial, segurança de interfaces, APIs, Python e FastAPI, React, PostgreSQL, Supabase, isolamento entre organizações, Docker, Nginx, infraestrutura, integração e entrega contínuas, integrações externas e regras de negócio.

A presença de uma tecnologia ou de um padrão de código não comprova a existência de uma vulnerabilidade. A aplicabilidade e o resultado de cada verificação dependem do alvo, da propriedade de segurança investigada e das evidências obtidas.

### Plataformas gerenciadas e ambientes de implantação

A auditoria também investiga as configurações e as fronteiras de segurança de Vercel, Render, Netlify, Railway, Cloudflare, Firebase, Supabase, Neon, AWS Amplify, Fly.io, Replit, Lovable e Bolt. O perfil considera tanto aplicações hospedadas nesses serviços quanto as integrações entre front-end, APIs, bancos de dados, funções, armazenamento, autenticação e mecanismos de implantação.

As verificações abrangem a exposição de serviços e ambientes de prévia, a segregação entre produção e desenvolvimento, a distribuição de variáveis e segredos entre compilação e execução, permissões administrativas, regras de acesso aos dados, cache, redes, domínios, funções, tarefas, webhooks, integração contínua, registros, limites e recuperação. A análise relacional considera como as configurações de diferentes provedores afetam uma mesma propriedade de segurança.

O agente identifica as plataformas utilizadas a partir do repositório e das evidências autorizadas, ativando as verificações pertinentes. O módulo distingue configuração declarada no código de configuração efetivamente aplicada pelo provedor. A auditoria local não exige contas, credenciais ou acesso administrativo. Quando a investigação depender de configuração que não esteja disponível no repositório, o agente utiliza evidências redigidas fornecidas pelo responsável ou, mediante autorização explícita, consultas administrativas somente leitura. A indisponibilidade dessa evidência é registrada como lacuna, sem presumir proteção ou exposição. Testes dinâmicos são realizados em ambientes isolados, com dados e serviços sintéticos, não contra a infraestrutura dos provedores.

O catálogo e os critérios estão em [Plataformas gerenciadas](references/21-managed-platforms.md). A pesquisa externa, quando habilitada, também considera riscos emergentes, avisos de segurança e alterações de comportamento das plataformas identificadas. Provedores não catalogados podem ser investigados pelas verificações transversais e pelo protocolo de expansão colaborativa, sem substituir as regras existentes de autorização e evidência.

## Critérios de verificação e evidências

A unidade de cobertura é a combinação entre uma verificação e um alvo. Antes de executar um teste conclusivo, o agente precisa estabelecer um oráculo, ou seja, o conjunto de critérios que permite distinguir uma violação de segurança de um comportamento permitido.

A biblioteca de oráculos oferece famílias reutilizáveis para autorização, autenticação, isolamento, fluxo de dados, criptografia, integridade, configuração, dependências, regras de negócio e outras propriedades. O agente seleciona uma família pertinente e parametriza os critérios conforme o alvo. O planejamento pode ser aprovado em lote, sem exigir uma autorização individual para cada verificação.

Sem um critério adequado ou evidências suficientes, o resultado permanece inconclusivo. A ausência de detecção não representa comprovação de segurança.

## Validação dos resultados

O agente produz um relatório preliminar em JSON, com os registros de investigação, achados, evidências, testes, consultas, lacunas e decisões. O plano de verificações e as decisões humanas são mantidos sob custódia independente do agente.

O programa `validate-audit.py` confronta o relatório com os contratos estruturais, o planejamento e os registros de autorização. Também calcula as métricas derivadas e verifica a consistência dos estados declarados. O HTML é produzido pelo agente a partir do JSON final revalidado.

Existem duas dimensões de completude. O estado global considera a superfície inventariada; a completude do escopo considera as verificações autorizadas. Uma auditoria exclusivamente estática pode concluir seu escopo sem declarar concluída a investigação global. As superfícies não investigadas continuam registradas.

## Utilização

O projeto é destinado a agentes de IA capazes de ler arquivos, utilizar ferramentas locais e trabalhar sobre um repositório autorizado. O validador não executa a auditoria: ele verifica os registros produzidos durante a investigação.

### Preparação

1. Mantenha o pacote completo em um diretório confiável, separado do repositório auditado e protegido contra alterações pelo agente.
2. Disponibilize Python 3.11 ou superior e a biblioteca `jsonschema`, com suporte ao padrão JSON Schema 2020-12, em ambiente confiável.
3. Configure as permissões, a custódia dos artefatos, as restrições de dados e o isolamento exigidos pelo `SKILL.md`. Consulte também `HOST-CUSTODY.md`. O protocolo é independente do sistema operacional. Use os controles disponíveis em Linux, Windows, macOS ou outros ambientes. O auxiliar de custódia é opcional; a verificação pode ser realizada por mecanismos equivalentes. A falta de custódia ou isolamento verificável não impede a análise estática autorizada e segura, mas deve ser registrada como lacuna.
4. Verifique a integridade do pacote:

```bash
python validate-audit.py --verify-package
```

### Início da auditoria

Disponibilize ao agente o caminho do pacote e o caminho do repositório autorizado. Solicite a execução do protocolo, sem alterações no código auditado.

Exemplo de instrução:

> Execute a auditoria de segurança conforme o `SKILL.md` deste pacote sobre o repositório local autorizado. Utilize o perfil `baseline`. Identifique as tecnologias, ferramentas e superfícies aplicáveis. Prepare o inventário e o plano de verificações, respeite as autorizações e as condições de isolamento e registre os achados, as evidências e as lacunas. Não altere o repositório. Produza o relatório preliminar para validação independente e apresente os resultados para decisão humana.

A escolha das ferramentas depende das tecnologias identificadas e do ambiente de execução. Ferramentas indisponíveis, operações não autorizadas e testes não executáveis são registrados como limitações, nunca como resultados presumidos.

O [SKILL.md](SKILL.md), nas seções 3.21 e 5.4, detalha a preparação do plano, a materialização dos oráculos, o registro das autorizações e a finalização do relatório.

## Arquivos do projeto

| Arquivo | Responsabilidade |
|---|---|
| [`SKILL.md`](SKILL.md) | Especificação operacional da auditoria. |
| [`references/`](references/) | Catálogo técnico e protocolo de oráculos. |
| [`catalog-index.json`](catalog-index.json) | Identificação das verificações e integridade das referências. |
| [`oracle-library.json`](oracle-library.json) | Famílias reutilizáveis de critérios de investigação. |
| [`audit-report.schema.json`](audit-report.schema.json) | Contrato estrutural do relatório. |
| [`check-plan.schema.json`](check-plan.schema.json) | Contrato do planejamento da auditoria. |
| [`human-decisions.schema.json`](human-decisions.schema.json) | Contrato dos registros de autorização e decisão. |
| [`validate-audit.py`](validate-audit.py) | Validação semântica e cálculo das métricas. |
| [`host-preflight.py`](host-preflight.py) | Auxiliar opcional de custódia: verificação DAC em Linux ou orientação para verificação externa. |
| [`test-validator.py`](test-validator.py) | Testes automatizados do validador e dos contratos. |
| [`HOST-CUSTODY.md`](HOST-CUSTODY.md) | Procedimento de custódia independente do sistema operacional. |

## Limites de aplicação

O protocolo não substitui ferramentas especializadas de segurança, mecanismos de isolamento, controles de acesso ou revisão humana. A consistência do relatório não comprova a autenticidade das evidências nem a ausência de vulnerabilidades. A eficácia da detecção em aplicações reais precisa ser avaliada empiricamente antes de utilizar o protocolo como mecanismo de aprovação para produção.

## Autor

**Gui Castro**

- Site: https://www.oguicastro.com
- LinkedIn: https://www.linkedin.com/in/oguicastro
- Licença: MIT
