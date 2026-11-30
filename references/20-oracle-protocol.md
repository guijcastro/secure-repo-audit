# Protocolo de oráculos por check × alvo (4.2)

Cada entrada do catálogo é uma hipótese de investigação, não um oráculo automaticamente suficiente. O índice liga 100% dos IDs a uma referência e à política `target_specific_required`. `candidate_oracle_id`, quando presente, é apenas sugestão de classe DT; confirme equivalência de propriedade, método, alvo, stack e controles. Ausência de candidato não significa inaplicabilidade. Não invente um mapeamento apenas para concluir cobertura.

## Contrato prévio (plano externo)

Para cada unidade aplicável, o humano/host congela `oracle` antes do teste conclusivo. Pode ser `null` quando só existe triagem, não há método seguro ou a hipótese ainda está indefinida. Uma unidade não aplicável pode ter `oracle: null`. O objeto contém:

- `property`: propriedade de segurança e regra de negócio concreta, com a fronteira e o recurso relevantes.
- `method`: método autorizado (`static`, `configuration`, `dependency`, `manual`, `dynamic`). Pesquisa externa isolada não confirma resultado do alvo.
- `violation_criterion`: observação falsificável que demonstra a violação.
- `secure_criterion`: observação falsificável esperada se o controle funcionar.
- `preconditions`: condições necessárias, entradas e limites do cenário.
- `controls`: controles positivos/negativos de funcionamento e integridade (para análise estática, cobertura do fluxo, resolução dos caminhos e pressupostos; para dinâmica, fixture e controle válido).
- `coverage_scope`: conjunto delimitado de caminhos, identidades, operações e condições que o teste deve cobrir para fechar esta unidade.
- `reference_id`: ID canônico do próprio check ou ID DT candidato, quando sua equivalência tiver sido revisada. Para PROP, use o próprio ID ou uma classe DT. O índice contém apenas sugestões, não restringe adaptação justificada.

`oracle_sha256` é o SHA-256 canônico do objeto `oracle` (mesma serialização da §4.3). O teste iniciado referencia esse hash; `expected` é exatamente `secure_criterion`, fixado antes da execução. O agente não cria oráculo depois de observar o resultado. Se a unidade congelada não possui oráculo adequado, permaneça inconclusiva/lacuna; formule uma proposta de expansão ou um novo ciclo com novo plano. Nunca reescreva a revisão histórica para justificar uma conclusão.

## Registro e decisão

`oracle_result` é null em triagem sem oráculo; quando preenchido contém `outcome: violation_observed | secure_behavior_observed | inconclusive`, `preconditions_met`, `controls_passed`, `scope_complete` e `evidence_ids` vinculados às evidências do teste. Evidência primária local deve demonstrar a observação e controles; se o método falhar, houver caminho desconhecido, condição não coberta, ausência de fixture ou controle falho, registre inconclusão/lacuna. Não use texto gerado pelo modelo como evidência.

- `confirmed`: violação observada, pré-condições e controles satisfeitos, evidência local. Pode confirmar uma ocorrência sem cobrir todo o alvo; nesse caso `scope_complete: false`, unidade detectada com `partial: true` e lacuna.
- `not_detected`/`refuted`: comportamento seguro observado conforme critério, controles válidos, escopo planejado integralmente verificado. Refutação só vale para a hipótese delimitada. Negativa parcial é inconclusiva para fechamento da unidade; preserve observações e lacunas.
- `inconclusive`, `blocked`, `not_run`, `not_executable`: não concluem a unidade. `not_applicable` requer justificativa de aplicabilidade independente.

## Como construir um oráculo por método

| Método | Condição positiva | Condição negativa | Motivo de inconclusão |
|---|---|---|---|
| Estático | Fluxo comprovado de entrada não confiável a operação sensível, com controle ausente/ineficaz e propriedade violada | Todos os caminhos da unidade resolvidos; controles efetivos demonstrados nos contextos relevantes | Reflexão, fluxo desconhecido, dependência ou implementação não resolvida |
| Configuração | Valor efetivo e contexto de implantação violam política aplicável | Configuração efetiva e precedência verificadas no escopo, inclusive overrides | Só default, ambiente desconhecido ou controle compensatório não verificável |
| Dependência | Identidade/versão resolvida e advisory aplicável à propriedade examinada; alcance separado | Fonte necessária consultada com sucesso e versão demonstravelmente fora do intervalo pertinente | Consulta falha, versão indefinida, intervalo ou identidade ambíguos |
| Manual | Artefatos locais e revisão reproduzível demonstram violação concreta | Revisão documentada de todos os elementos do escopo, com regra de decisão explícita | Opinião, ausência de requisito ou evidência insuficiente |
| Dinâmico | Efeito não autorizado observado em fixture isolada, com controle válido | Efeito proibido não ocorre e controle válido funciona em todos os casos planejados | Ambiente inadequado, timeout, erro, cobertura insuficiente ou limpeza não verificada |

Estas são estruturas para elaborar critérios, não oráculos universais. Exemplos DT das referências 15 e 19 permanecem candidatos. Não conclua por ausência de padrão, resposta HTTP isolada, grep vazio, entropia, reflexão, mensagem de erro ou retorno de um scanner sem demonstrar o que o teste efetivamente mede. O validador verifica vínculo, estado e consistência, não interpreta suficiência semântica dos critérios nem autentica evidência. Revisão humana/host continua necessária.
