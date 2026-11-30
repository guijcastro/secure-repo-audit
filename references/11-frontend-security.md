### 3.11 Front-end hacking — catálogo técnico

45 técnicas organizadas por posição do atacante. Todas mapeadas
para CWE e OWASP 2025.

#### XSS e injeção de markup

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-01 | Reflected XSS | 79 | A05 | Enviar canário em cada parâmetro GET e inspecionar body |
| FX-02 | Stored XSS | 79 | A05 | Inserir `<img src=x onerror=alert(1)>` via API, visitar listagem |
| FX-03 | DOM XSS via `location.hash` | 79 | A05 | Sandbox com `#<img onerror>` + canário |
| FX-04 | DOM XSS via `location.search` | 79 | A05 | Idem via `?q=` |
| FX-05 | DOM XSS via `document.referrer` | 79 | A05 | Setar referrer no sandbox |
| FX-06 | Mutation XSS (mXSS) | 79 | A05 | Requer navegador real isolado; sem ele, `not_executable` |
| FX-07 | Self-XSS | 79 | A05 | Requer interação social; `needs_manual_verification` |
| FX-08 | Blind XSS | 79 | A05 | Usar exclusivamente receptor-canário local isolado; sem ambiente apropriado, `needs_manual_verification` |
| FX-09 | XSS em SVG | 79 | A05 | Enviar SVG com `<script>` e verificar MIME |
| FX-10 | XSS via Markdown | 79 | A05 | `[x](javascript:alert(1))` + `<img onerror>` |

#### CSP e Trusted Types

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-11 | CSP ausente | 693 | A06 | Inspecionar header |
| FX-12 | CSP com `unsafe-inline` | 693 | A06 | Injetar `<script>` inline |
| FX-13 | CSP com `unsafe-eval` | 693 | A06 | `eval('1+1')` |
| FX-14 | Trusted Types não aplicado | 79 | A05 | `not_executable` |

#### Prototype pollution e clobbering

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-15 | Pollution via `Object.assign` | 1321 | A05 | `{"__proto__":{"polluted":true}}` |
| FX-16 | Pollution via merge | 1321 | A05 | Idem |
| FX-17 | Pollution server-side | 1321 | A05 | POST `__proto__[x]=1` |
| FX-18 | DOM clobbering | 79 | A05 | `<a id="x">` e `window.x` |
| FX-19 | Sanitizer bypass via `name`/`id` | 79 | A05 | `<form name="location">` |

#### Comunicação cross-origin

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-20 | `postMessage` target `*` | 345 | A08 | Inspecionar chamadas |
| FX-21 | Handler sem validação de `origin` | 346 | A08 | Enviar com `origin: 'https://evil'` |
| FX-22 | `postMessage` handler com `eval`/`innerHTML` | 95/79 | A05 | Enviar payload |
| FX-23 | CORS refletindo origem | 942 | A02 | Origem sintética distinta em rede isolada |
| FX-24 | CORS com `null` origin | 942 | A02 | `Origin: null` |
| FX-25 | CORS `*` + credenciais | 942 | A02 | Inspecionar header como indicador de configuração; não comprova leitura com credenciais |
| FX-26 | CSRF sem token | 352 | A01 | Form cross-origin |

#### CSRF variantes

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-27 | CSRF em GET | 352 | A01 | `<img src="/action">` |
| FX-28 | CSRF em JSON | 352 | A01 | `enctype="text/plain"` |
| FX-29 | SameSite bypass via subdomínio | 352 | A01 | `needs_manual_verification` |
| FX-30 | Cookie sem `SameSite` | 1275 | A01 | Inspecionar header |

#### Clickjacking e framing

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-31 | Clickjacking | 1021 | A06 | iframe do endpoint |
| FX-32 | Tabnabbing | 1022 | A06 | `target="_blank"` sem proteção efetiva de opener; considerar comportamento do navegador |
| FX-33 | Frame busting bypass | 1021 | A06 | `needs_manual_verification` |

#### Redirects e navegação

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-34 | Open redirect | 601 | A01 | URL-canário sintética, sem seguir redirecionamento externo |
| FX-35 | `javascript:` em `href` | 79 | A05 | `javascript:alert(1)` |
| FX-36 | `data:` em `src` | 79 | A05 | `data:text/html,<script>` |
| FX-37 | Redirect via `window.open` sem `noopener` | 1022 | A06 | Inspecionar chamadas |

#### XS-Leaks e cache

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-38 | XS-Search (timing) | 208 | A06 | `not_executable` |
| FX-39 | XS-Leak via `onerror` | 208 | A06 | `not_executable` |
| FX-40 | Web cache poisoning | 349 | A08 | Enviar `X-Forwarded-Host` |
| FX-41 | Cache deception | 525 | A06 | Requisitar `.css` de endpoint autenticado |

#### Sessão e storage

| ID | Técnica | CWE | OWASP | Teste |
|---|---|---|---|---|
| FX-42 | Token em `localStorage` | 922 | A01 | Inspecionar storage |
| FX-43 | XSS persistence via `localStorage` | 79 | A05 | Setar payload e recarregar |
| FX-44 | Referrer leakage de token | 598 | A06 | Inspecionar `Referer` |
| FX-45 | Autocomplete em campo sensível | 525 | A06 | `<input type="password" autocomplete="new-password">` |

