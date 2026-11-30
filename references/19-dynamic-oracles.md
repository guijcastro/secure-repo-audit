### 3.19 Oráculos mínimos por classe e ampliação da matriz dinâmica

As seguintes verificações complementam DT-01–DT-25. Não substituem entradas originais. O teste deve possuir condição de sucesso e de falha definida antes de executar; o harness e as fixtures pertencem ao auditor. Use o método mais seguro capaz de produzir evidência, não a execução a qualquer custo.

| ID | Propriedade | Oráculo mínimo (ambiente isolado) |
|---|---|---|
| DT-26 | Autorização de objeto/função | Matriz de duas identidades sintéticas, recurso privado e controle autorizado; comprovar leitura/alteração não autorizada, não só status HTTP |
| DT-27 | Autenticação/sessão | Token/cookie sintético inválido, expirado ou revogado conforme política; nenhuma função protegida executa; controle válido funciona |
| DT-28 | Injeção SQL/NoSQL | Query instrumentada ou banco de fixture demonstra alteração não autorizada da semântica; erro ou string refletida não basta |
| DT-29 | Arquivos/traversal/upload | Canário privado dentro do sandbox, fora da raiz lógica; leitura/escrita indevida comprovada e limpeza verificada |
| DT-30 | SSRF | Serviço-canário local observa acesso indevido segundo política simulada de destinos; não usar rede externa |
| DT-31 | Concorrência/workflow | Estado final viola invariante documentado sob pequeno conjunto de operações controladas; compare com execução serial |
| DT-32 | RLS/multi-tenancy | Role efetiva da aplicação e contas sintéticas; SELECT/INSERT/UPDATE/DELETE conforme política por tenant; evidência de estado e identidade |
| DT-33 | Webhook e replay | Assinatura inválida/mensagem duplicada sintética não gera efeito indevido; controle válido processado conforme contrato |
| DT-34 | Limites de recursos | Verificar limite configurado e resposta controlada com carga pequena autorizada; não exaurir serviço |
| DT-35 | Logs/alertas | Evento sintético de segurança produz registro/alerta previsto e não contém dados sensíveis; verificar coleta, não apenas chamada de logger |
| DT-36 | Falha aberta | Serviço dependente simulado falha; operação sensível permanece negada ou segura conforme requisito; controle normal funciona |
| DT-37 | Agentes/RAG | Ferramenta mock e canários por tenant; conteúdo não confiável não atravessa autorização externa ao modelo |
| DT-38 | Cache/isolamento | Duas identidades e resposta sintética privada; nenhuma recuperação cruzada pelo cache; observar cabeçalhos e conteúdo |

---

