# Custódia independente: referência operacional (4.3.0)

Este procedimento fornece uma fronteira mínima de autoridade para os artefatos, não um runtime de auditoria. Não concede permissões ao agente, não cria contas, não instala pacotes, não executa o alvo e não implementa sandbox ou filtro de dados. A administração do host é responsabilidade do humano. Use apenas em ambiente autorizado.

## 1. Separação real de autoridade

- Use duas identidades sem privilégios administrativos, distintas, ou fronteiras equivalentes de autoridade: uma para a execução do agente e outra para o custodiante humano/serviço confiável. O agente não pode possuir sudo, acesso ao socket Docker, credenciais do custodiante, ferramenta remota com autoridade equivalente ou capacidade de alterar o runtime, pacote, Python/venv, registros e processos do custodiante.
- Instale o pacote em diretório confiável fora do repositório e da área gravável pelo agente. Assegure que os arquivos e todos os ancestrais não sejam graváveis pela identidade do agente ou seus grupos. Não execute Python, ferramentas ou dependências localizadas no alvo. Preserve o pacote recebido e sua identidade por hashes registrados fora do agente.
- Reserve uma árvore separada, privada (por exemplo, `0700` em sistemas POSIX ou ACL equivalente), para snapshots, planos congelados e revisões, decisões humanas, evidências primárias e relatório final. O agente produz somente propostas e drafts em sua área de trabalho. Não monte a árvore de custódia com escrita no sandbox. Se o agente precisar ler parte do plano, exponha uma cópia redigida, sem autoridade de escrita na fonte. Não dê ao agente acesso ao terminal/shell do custodiante.
- Use um mecanismo de transferência controlado pelo host: aceite apenas arquivos regulares esperados, com limites de tamanho, sem links ou nomes fornecidos pelo alvo. Abra e copie a partir de descritor verificado em operação controlada; não siga links, não importe código, não execute macros e não permita corrida de substituição. Revise classificação de dados antes de copiar. Nunca trate arquivos da área de trabalho como prova de aprovação.

## 2. Verificação prévia (ambiente do custodiante)

A custódia independente depende das permissões efetivas e das fronteiras de autoridade, não do sistema operacional. O auxiliar `host-preflight.py` é opcional e implementa verificações DAC específicas do Linux. Não é exigido pelo validador nem pela auditoria estática. Use controles nativos ou equivalentes no ambiente confiável e preserve as evidências da verificação.

| Ambiente | Referência de controle |
|---|---|
| Linux e WSL | Identidades distintas, permissões POSIX, ACLs, mounts e privilégios efetivos. Em WSL, considere também acesso pelo Windows, permissões dos volumes montados e interoperabilidade. |
| Windows | Identidades distintas, permissões efetivas NTFS/ACL, grupos, privilégios administrativos, propriedade e acesso indireto. Não trate atributo de arquivo somente leitura como fronteira de segurança. |
| macOS | Identidades distintas, permissões POSIX, ACLs, propriedade, privilégios administrativos e acesso indireto. |
| Containers, máquinas virtuais e ambientes remotos | Identidades e permissões no host e no ambiente de execução, mounts, credenciais, acesso ao runtime e controles de transferência. |

Para qualquer ambiente, o custodiante deve confirmar, por mecanismos confiáveis e fora da autoridade do agente, que o agente não pode modificar o pacote, seus ancestrais, o runtime confiável, os registros de autorização, o plano congelado, as evidências preservadas nem os resultados finais. Considere links, junctions, ACLs herdadas, grupos, privilégios e ferramentas indiretas conforme aplicável. Verifique com artefatos sintéticos e controles efetivos, sem executar o código alvo. Registre método, identidade, escopo, limitações e evidências. A simples declaração do agente não comprova custódia.

Se a verificação automática específica não estiver disponível, utilize a verificação externa equivalente. Se nenhuma fronteira de custódia verificável existir, registre a lacuna e mantenha o estado global `INCOMPLETE`; não declare independência de aprovação ou planejamento. A leitura estática autorizada e segura pode prosseguir sem essa garantia. A execução dinâmica continua sujeita integralmente aos controles da §1.2 do `SKILL.md`.

### Exemplo opcional em Linux

Exemplo: `PACKAGE` e `CUSTODY` devem ser caminhos absolutos existentes, sob diretórios de propriedade confiável. O procedimento não presume a instalação em um caminho específico. Não utilize `/tmp`, um diretório gravável pelo agente ou um mount compartilhado com privilégios desconhecidos.

```bash
# Execute como custodiante não-root, em shell confiável, fora do alvo.
# Defina os caminhos reais e o UID real do agente previamente.
umask 077
install -d -m 0700 "$CUSTODY"
python3 -I "$PACKAGE/host-preflight.py" --package "$PACKAGE" \
  --custody "$CUSTODY" --agent-uid "$AGENT_UID"
python3 -I "$PACKAGE/validate-audit.py" --verify-package
```

`host-preflight.py`, no modo Linux com `--agent-uid`, verifica separação de UIDs, proprietário, bits de escrita de grupo/outros, links, ACL POSIX estendida e ancestrais. Não prova isolamento, capabilities, mounts, sudo, namespaces, ferramentas MCP, acesso por outros serviços, SELinux/AppArmor, ataques concorrentes ou autenticidade. Verifique externamente as permissões efetivas do agente e a impossibilidade de modificar cada insumo, inclusive por ferramentas indiretas. Se essa separação não puder ser estabelecida (por exemplo, IDE e custodiante sob a mesma identidade), não declare custódia independente. Um relatório pode ser experimental, mas não constitui verificação independente de aprovação/planejamento. Registre a lacuna, mantenha `INCOMPLETE` e não use o exit code como autorização. O código de saída 2 do auxiliar indica que ele não comprovou a custódia e que a verificação deve ser realizada externamente; não constitui proibição de executar a auditoria estática autorizada.

`--verify-package` confere os bytes das referências contra o índice instalado; compare os hashes impressos com os retidos externamente. Ele não autentica um índice e pacote adulterados juntos. Preserve bytes LF/BOM exatamente como distribuídos. Não autorize o agente a recalcular a expectativa de integridade.

## 3. Durante a auditoria

1. O humano autoriza o escopo, recebe o inventário e examina a aplicabilidade, os oráculos e os riscos de cada unidade. O custodiante registra os hashes e salva o plano inicial, antes de iniciar os checks. Revise os oráculos materializados e as exclusões, agrupe o trabalho por família e registre um evento humano real `kind: plan`, `mode: batch` por revisão com o digest emitido por `--plan-digest` (§3.21), antes de executar a revisão; não conceda ao agente escrita no plano ou nos eventos. O digest não autentica a decisão se a custódia for inexistente. A ordem e timestamps são fatos do host, não do agente.
2. Autorizações e decisões de parada/expansão/reclassificação são registradas pelo custodiante a partir do evento humano real. Reclassificação exige evidências locais redigidas; confira o objeto canônico definido em `trust_review_hash` no validador (snapshot, estados, justificativa, registros de evidência ordenados por ID). Use `trust_review_sha256` somente nesse tipo de decisão; em outros, null. O evento não cria permissão para rodar código hostil.
3. Preserve cada revisão externa do plano, sem reescrever o histórico. Use `--prior-plan` para confrontar o prefixo. Conserve logs, evidências e recibos de aprovação no escopo de retenção autorizado. A decisão humana não pode ser substituída por uma declaração de texto do agente.
4. Em caso de leitura remota, o gate de dados e filtro local anterior à inferência precisam estar implementados no host. Para dinâmica, execute §1.2 em ambiente isolado separado. Este procedimento de custódia não é nenhum desses dois controles.

## 4. Finalização

Os comandos do validador são independentes do sistema operacional. O exemplo abaixo usa sintaxe de shell POSIX; em Windows, utilize os mesmos argumentos com os caminhos e a sintaxe do terminal escolhido.

Depois de receber e preservar um draft redigido, rode fora do alvo, com Python 3.11+ e `jsonschema` confiáveis. As variáveis devem apontar a arquivos sob a custódia, e o diretório de saída não pode ser gravável pelo agente.

```bash
python3 -I "$PACKAGE/validate-audit.py" "$CUSTODY/draft.json" \
  --plan "$CUSTODY/check-plan.json" \
  --decisions "$CUSTODY/human-decisions.json" \
  --finalize "$CUSTODY/audit-report.json"
python3 -I "$PACKAGE/validate-audit.py" "$CUSTODY/audit-report.json" \
  --plan "$CUSTODY/check-plan.json" \
  --decisions "$CUSTODY/human-decisions.json"
```

Adicione `--prior-plan` quando houver revisão. Se não houver decisão externa, omita `--decisions`, não fabrique uma. Guarde o exit code e saída do processo real. O JSON final válido pode estar `INCOMPLETE`. A verificação de consistência não comprova cobertura real, execução de controles nem a verdade de evidências ou segurança da aplicação. A aplicação de release exige decisão independente.
