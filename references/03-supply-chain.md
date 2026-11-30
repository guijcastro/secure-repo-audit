### 3.3 A03:2025 — Software Supply Chain Failures

Agrupamento de controles do catálogo base; cobertura oficial deve ser calculada conforme §5.2.

#### CWE-494 — Download of Code Without Integrity Check
**O que procurar:** `curl | sh`, `postinstall` com download.
**Teste:** inspecionar `package.json.scripts`.

#### CWE-506 — Embedded Malicious Code
**O que procurar:** strings ofuscadas, `eval(atob(...))`.
**Teste:** extrair e decodificar.

#### CWE-829 — Inclusion of Functionality from Untrusted Control Sphere
**O que procurar:** dependência de registry não oficial, git URL direta.
**Teste:** verificar registry, origem e integridade a partir de metadados autorizados; consulta pública apenas se permitida e pacote não privado.

#### CWE-1104 — Use of Unmaintained Third Party Components
**O que procurar:** sinais de fim de suporte, abandono ou ausência de manutenção, incluindo idade de releases.
**Teste:** verificar avisos de manutenção, upstream e política de suporte; tempo desde último release não confirma abandono. Consultas externas só com autorização.

#### CWE-1329 — Reliance on Component That is Not Updateable
**O que procurar:** dependência pinada em versão vulnerável sem plano.
**Teste:** consultar CVE da versão.

#### CWE-1357 — Reliance on Insufficiently Trustworthy Component
**O que procurar:** fork não auditado de pacote popular.
**Teste:** diff com upstream.

#### CWE-1395 — Dependency on Vulnerable Third-Party Component
**O que procurar:** versão afetada por CVE conhecida.
**Teste:** consultar fonte oficial.

#### CWE-1426 — Improper Validation of Generative AI Output
**O que procurar:** `import(nome_gerado_pelo_LLM)` sem allowlist.
**Teste:** verificar se output de modelo controla resolução de dependência sem validação; existência no registry não comprova confiança. Não consultar nomes privados nem instalar.

