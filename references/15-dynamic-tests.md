### 3.15 Matriz de testes dinâmicos

Executar conforme Fase 6: impacto potencial, incerteza, invariantes e orçamento. A coluna Sandbox indica viabilidade condicionada a fronteira verificada; não é autorização. A matriz é base, não limite. Se a semântica do navegador for necessária, usar navegador real isolado; sem ele, `not_executable`. Todos os payloads são exemplos de triagem, a adaptar a fixtures locais. Nenhum retorno isolado comprova exploração.

| ID | Classe | Payload | Sink | Confirmação | CWE | Sandbox |
|---|---|---|---|---|---|---|
| DT-01 | DOM XSS via hash | Fixture com canário inofensivo no fragmento | innerHTML | Execução observada de canário inofensivo no contexto correto; reflexão isolada não confirma | 79 | sim |
| DT-02 | DOM XSS via search | Fixture com canário inofensivo na query | innerHTML | Execução observada de canário inofensivo no contexto correto; reflexão isolada não confirma | 79 | sim |
| DT-03 | DOM XSS via referrer | Referrer com payload | innerHTML | Execução observada de canário inofensivo no contexto correto; reflexão isolada não confirma | 79 | sim |
| DT-04 | DOM XSS via postMessage | `e.data` com payload | innerHTML | Execução observada de canário inofensivo no contexto correto; reflexão isolada não confirma | 79 | sim |
| DT-05 | `eval` sink | `1+1` | `eval` | Entrada não confiável controla expressão avaliada; resultado do canário e fluxo comprovados | 95 | sim |
| DT-06 | `Function` sink | `return 1+1` | `new Function` | Entrada não confiável controla expressão avaliada; resultado do canário e fluxo comprovados | 95 | sim |
| DT-07 | `setTimeout` string | `AUDIT` | `setTimeout(str)` | Entrada não confiável controla código executado; canário observado | 95 | condicionado |
| DT-08 | `document.write` | `<img src=x>` | document.write | Inserção de markup não autorizado e impacto contextual; execução exige navegador | 79 | condicionado |
| DT-09 | Pollution via object literal | `{"__proto__":{"x":1}}` | Merge profundo | `({}).x === 1` | 1321 | sim |
| DT-10 | Pollution via query | `__proto__[x]=1` | Parser de query | `({}).x === 1` | 1321 | sim |
| DT-11 | Pollution via lodash | Merge com `__proto__` | `_.merge` | `({}).x === 1` | 1321 | sim |
| DT-12 | DOM clobbering | `<a id="x">` | `window.x` | Colisão altera decisão ou sink relevante; presença de elemento não basta | 79 | sim |
| DT-13 | Clobbering via `name` | `<form name="location">` | Referência de segurança efetivamente utilizada | Colisão observada; não presumir sobrescrita de propriedade protegida | 79 | sim |
| DT-14 | CORS refletindo origem | Origem sintética distinta em rede isolada | Header | Leitura indevida de resposta protegida em navegador | 942 | condicionado |
| DT-15 | CORS `null` origin | `Origin: null` | Header | Leitura indevida a partir de origem opaca em navegador | 942 | condicionado |
| DT-16 | CORS `*` + credenciais | — | Header | Indicador de configuração; navegador bloqueia leitura com credenciais; confirmar somente impacto distinto comprovado | 942 | condicionado |
| DT-17 | postMessage sem origin | Evento de origem sintética não autorizada | Handler | Ação protegida indevidamente executada por origem não autorizada, em navegador quando aplicável | 346 | condicionado |
| DT-18 | postMessage wildcard | `postMessage(data, '*')` | Target | Dados protegidos acessíveis a origem não autorizada; inspeção estática é triagem | 345 | condicionado |
| DT-19 | Open redirect | URL-canário sintética, sem seguir redirecionamento externo | `Location` | Redirecionamento para destino não permitido segundo política; não seguir a URL | 601 | sim |
| DT-20 | `javascript:` em href | `javascript:alert(1)` | `<a href>` | Executa | 79 | não |
| DT-21 | `data:` em src | `data:text/html,<script>` | `<iframe src>` | Executa | 79 | não |
| DT-22 | Tabnabbing | `target=_blank` | Link | Acesso efetivo indevido a opener; considerar noopener implícito em navegadores modernos | 1022 | condicionado |
| DT-23 | Clickjacking | iframe do alvo | Header | Framing indevido permitido e ação sensível manipulável; considerar CSP frame-ancestors | 1021 | não |
| DT-24 | mXSS | Payload em sanitizer | innerHTML pós-sanitize | Execução de canário após parsing/sanitização em navegador isolado | 79 | condicionado |
| DT-25 | XS-Leak timing | `img.onerror` | Resposta binária | Diferença observável e repetível em fixture sob orçamento; vincular a informação protegida | 208 | condicionado |

---

