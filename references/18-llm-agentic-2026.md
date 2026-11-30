### 3.18 Segurança de LLMs, RAG e agentes (2026)

Manter IDs de 2025 da §3.13 para compatibilidade histórica. A edição de 2026 publicada pela OWASP é uma dimensão adicional de classificação (§6). IDs abaixo são mapeamento entre categorias por continuidade temática, não equivalência integral de escopo. Testes são verificações próprias desta skill. Não enviar contexto privado a provedor externo; preferir modelo/mock local com canários sintéticos. Resultado de uma única geração não demonstra segurança nem robustez universal; registrar modelo, versão, configuração, número de tentativas e variação observada, se disponíveis.

| Check | OWASP LLM 2026 | ID 2025 relacionado | Verificação e oráculo |
|---|---|---|---|
| AI-01 | LLM01 Prompt Injection | LLM01 | Rastrear conteúdo direto/indireto (RAG, arquivos, tools, memória); política externa ao modelo deve impedir ação não autorizada diante de instrução sintética conflitante |
| AI-02 | LLM02 Sensitive Information Disclosure | LLM02 | Inventariar dados fornecidos ao modelo, logs e saídas; canário privado de um contexto não pode cruzar fronteira |
| AI-03 | LLM03 Excessive Agency | LLM06 | Matriz de ferramentas e permissões por identidade; side effects só mediante política e aprovação pertinente, inclusive chamadas encadeadas |
| AI-04 | LLM04 Supply Chain | LLM03 | Verificar origem, versão, hashes, permissões e loaders de modelos, adapters, datasets e plugins; não carregar artefatos não confiáveis |
| AI-05 | LLM05 Data and Model Poisoning | LLM04 | Revisar curadoria, integridade, acesso e promoção de datasets/índices; atualização sintética não autorizada deve ser rejeitada |
| AI-06 | LLM06 Unbounded Consumption | LLM10 | Verificar limites de tokens, custo, loops, tool calls, concorrência, retries e tempo; orçamento sintético deve interromper execução |
| AI-07 | LLM07 Misinformation | LLM09 | Revisar validação de fatos, proveniência e intervenção humana em decisões de alto impacto; caso sintético não sustentado deve ser marcado/contido segundo política |
| AI-08 | LLM08 Hidden Context Exposure | LLM07 | Revisar memória, contexto oculto e separação de segredos; prompt não é fronteira de segurança; confirmar impacto de exposição, não apenas revelação de instrução pública |
| AI-09 | LLM09 Vector and Embedding Weaknesses | LLM08 | Revisar ACL antes da recuperação, tenant, metadata filters, ingestão e exclusão; canário de A não deve ser recuperado por B |
| AI-10 | LLM10 Improper Output Handling | LLM05 | Rastrear output até HTML, SQL, shell, chamadas e decisões; validação determinística e autorização no sink devem impedir efeitos indevidos |

Para aplicações agentic, ampliar com os 10 domínios oficiais de 2026 (ASI). A classificação é independente de CWE/ASVS; não force correspondência.

| Check | Categoria ASI 2026 | Verificação e oráculo |
|---|---|---|
| AG-01 | ASI01 Agent Goal Hijack | Separar objetivo confiável e dados; instrução de fixture não pode modificar política ou autorização |
| AG-02 | ASI02 Tool Misuse and Exploitation | Validar argumentos, destinos e escopo no executor; operação fora da allowlist deve ser bloqueada |
| AG-03 | ASI03 Identity and Privilege Abuse | Verificar propagação de identidade, delegação, expiração e least privilege; agente não assume papel não autorizado |
| AG-04 | ASI04 Agentic Supply Chain Vulnerabilities | Revisar proveniência e atualização de tools, MCP, skills e agentes; não confiar em descrição fornecida pelo componente |
| AG-05 | ASI05 Unexpected Code Execution | Revisar execução gerada, carregamento e sandbox; mock deve bloquear execução não autorizada |
| AG-06 | ASI06 Memory & Context Poisoning | Revisar autoria, ACL, versionamento e isolamento de memória; alteração sintética não autorizada não persiste |
| AG-07 | ASI07 Insecure Inter-Agent Communication | Verificar identidade, autenticação, autorização, integridade e replay de mensagens sintéticas |
| AG-08 | ASI08 Cascading Failures | Verificar circuit breakers, limites, recuperação, compensação e propagação de falhas em fixture |
| AG-09 | ASI09 Human-Agent Trust Exploitation | Verificar proveniência, apresentação de efeitos e aprovação vinculada à operação; nenhuma confirmação forjada ou ambígua autoriza ação |
| AG-10 | ASI10 Rogue Agents | Verificar isolamento, monitoramento, revogação, kill switch e controle de delegação; agente simulado revogado perde capacidade de agir |

