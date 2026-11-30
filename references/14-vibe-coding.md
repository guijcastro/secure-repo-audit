### 3.14 Padrões de falha em código gerado por IA (vibe coding)

50 padrões de triagem associados a código produzido com IA. A procedência empírica individual não está demonstrada. Marcar `vibe_coding_pattern: true` e IDs pertinentes sem inferir autoria por IA nem elevar severidade automaticamente. Confirmação dinâmica aumenta confiança quando adequada, não impacto intrínseco.

| ID | Padrão | CWE | OWASP | Detecção |
|---|---|---|---|---|
| VC-01 | Segredo hardcoded em front-end | 798 | A02 | Alta entropia em `src/`, `public/`, `dist/` |
| VC-02 | Variável pública com valor secreto | 526 | A02 | `NEXT_PUBLIC_*`, `VITE_*` com `_KEY`/`_SECRET` |
| VC-03 | `.env` commitado | 260 | A02 | `git log --all -- .env*` |
| VC-04 | Source maps em produção | 540 | A02 | `sourceMappingURL` em bundle |
| VC-05 | `console.log` com PII | 532 | A09 | `console.log(req.*)` |
| VC-06 | Debug em produção | 489 | A02 | `DEBUG=true`, `app.set('env','development')` |
| VC-07 | CORS com origem refletida | 942 | A02 | `origin: true` |
| VC-08 | Headers de segurança ausentes | 693 | A06 | Sem `helmet()` |
| VC-09 | Body sem limite | 400 | A06 | Verificar limite efetivo; ausência de parâmetro explícito pode herdar default |
| VC-10 | HTTPS não forçado | 319 | A04 | Sem redirect/HSTS |
| VC-11 | Cookie sem flags | 1004/614/1275 | A07 | Verificar flags efetivas, sensibilidade, defaults e contexto; não exigir HttpOnly de cookies que devem ser lidos pelo cliente |
| VC-12 | JWT sem validação de alg | 347 | A08 | `jwt.verify` sem `algorithms` |
| VC-13 | Segredo JWT hardcoded | 798 | A07 | `jwt.sign(payload, 'secret')` |
| VC-14 | Sessão sem rotação | 384 | A07 | Session ID mantido após login |
| VC-15 | Sem rate limit em auth | 307 | A07 | Ausência de middleware |
| VC-16 | Reset com token reutilizável | 640 | A07 | Token em URL sem uso único |
| VC-17 | Comparação de senha fraca | 759/916 | A04 | `===`, `md5`, bcrypt rounds < 10 |
| VC-18 | Login sem MFA em admin | 308 | A07 | `/admin/*` com single-factor |
| VC-19 | Credenciais default | 1392 | A07 | Seed `admin/admin` |
| VC-20 | Auth via header confiado | 807 | A06 | `x-forwarded-user` |
| VC-21 | Autorização só no client | 602 | A06 | `isAdmin` em localStorage |
| VC-22 | Rota sem middleware de auth | 306 | A07 | `app.get('/api/*')` sem `requireAuth` |
| VC-23 | IDOR | 639 | A01 | `findById` sem `user_id` |
| VC-24 | RLS desabilitado | 284 | A01 | Verificar se isolamento exige RLS, grants e role efetiva; ausência de policy pode negar acesso por padrão |
| VC-25 | Service role key exposta | 798 | A02 | `SERVICE_ROLE_KEY` em `NEXT_PUBLIC_*` |
| VC-26 | SQL com template literal | 89 | A05 | `` db.query(`...${user}`) `` |
| VC-27 | NoSQL com objeto do usuário | 943 | A05 | `collection.find(req.body)` |
| VC-28 | Command injection | 77/78 | A05 | `exec(string)` com template |
| VC-29 | `eval`/`Function` com input | 95 | A05 | `eval(`, `new Function(` |
| VC-30 | `dangerouslySetInnerHTML`/`v-html` | 79 | A05 | HTML sem sanitização |
| VC-31 | Sanitização só client-side | 602 | A05 | `DOMPurify` só no client |
| VC-32 | Template injection | 1336 | A05 | `Handlebars.compile(user_input)` |
| VC-33 | Path traversal | 22 | A01 | `res.sendFile(req.params.path)` |
| VC-34 | SSRF | 918 | A01 | `fetch(req.body.url)` |
| VC-35 | Upload sem validação | 434 | A06 | `multer` sem `fileFilter` |
| VC-36 | Token em localStorage | 922 | A01 | `localStorage.setItem('token')` |
| VC-37 | Source map em produção | 540 | A02 | Alias de VC-04; não contar novamente |
| VC-38 | `postMessage` com `*` | 345 | A08 | `postMessage(data, '*')` |
| VC-39 | Handler `message` sem origin | 346 | A08 | `addEventListener('message')` sem `e.origin` |
| VC-40 | `location.href` com input | 601 | A01 | `location.href = params.next` |
| VC-41 | CSP com `unsafe-inline` | 693 | A06 | Header contém `unsafe-inline` |
| VC-42 | Sem SRI em script externo | 830 | A08 | `<script>` sem `integrity` |
| VC-43 | Lockfile ausente | 1104 (legado, não inferir abandono) | A03 | Verificar mecanismo de resolução e integridade aplicável; lacuna de reprodutibilidade, não CVE confirmada |
| VC-44 | Dependência alucinada | 1357 | A03 | Verificar identidade e resolução autorizadas; 404 isolado pode ser privado, erro ou indisponibilidade |
| VC-45 | `postinstall` arbitrário | 829 | A03 | `curl \| sh` |
| VC-46 | Dependência de git URL | 494 | A03 | Verificar revisão imutável, origem, integridade e política; URL Git não implica falha |
| VC-47 | `catch {}` silencioso em auth | 390 | A10 | `try { await login() } catch {}` |
| VC-48 | Resposta com stack trace | 209 | A06 | `res.status(500).json({ error: e.stack })` |
| VC-49 | Log com PII | 532 | A09 | `morgan` com `:body`; sobreposição com VC-05; deduplicar por causa/ocorrência |
| VC-50 | Estado de erro retornando 200 | 393 | A10 | `res.status(200).json({ success: false })` |

