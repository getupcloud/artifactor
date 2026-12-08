# Plan: contagem de CVEs por severidade + detail opcional + rules configuráveis (issue #9)

## Design

### `internal/metrics/metrics.go`

- `Handler{store, cveDetail}`; `New(store *scanner.Store, cveDetail bool)`.
- `vulnCount{severity, fixed string; count int}` e
  `vulnerabilityCounts(cves []scanner.CVE) []vulnCount`:
  - agrega por CVE id num map (severidade = maior rank entre matches;
    `fixed` = OR de `len(c.FixedIn) > 0` — o fix de um match é acionável
    mesmo que o match "vencedor" não o tenha);
  - ignora `VexStatus != ""` (mesma regra do `artifactor_image_cve`);
  - buckets ordenados por rank de severidade e `fixed` para output
    determinístico.
- `render()`: seção nova
  `# HELP/TYPE artifactor_image_vulnerabilities` + uma linha por
  bucket por instância (`formatSampleValue` com o count); as seções
  `artifactor_image_cve` e `artifactor_image_cve_vex_suppressed` só são
  montadas/renderizadas quando `h.cveDetail` (HELP/TYPE incluídos).
  Ordem: status, vulnerabilities, cve (detail), vex (detail),
  last_scan.

### `internal/metrics/metrics_test.go`

- Calls de `New(store)` → `New(store, true)`; `TestRender` ganha as
  linhas de contagem esperadas (api: critical/false=1, high/false=1
  por instância).
- Novo `TestVulnerabilityCounts`: fixture com dedup (2 matches da
  mesma CVE, um com fix), severidades mistas, CVE suprimida por VEX →
  buckets corretos.
- Novo `TestRenderNoCVEDetail`: `New(store, false)` → sem
  `artifactor_image_cve{` nem `_vex_suppressed{`, com a contagem e o
  status presentes.

### `main.go`

- Flag `--metrics-cve-detail` (env `METRICS_CVE_DETAIL`, default true)
  no FlagSet do `scan`; `metrics.New(store, *metricsCVEDetail)`.

### Chart / deploy

- `values.yaml`: `metrics.cveDetail: false`;
  `prometheusRule.enabled/severities/fixableOnly/namespaceSelector/excludeNamespaces/for`.
- `templates/deployment.yaml`: env `METRICS_CVE_DETAIL`
  (`.Values.metrics.cveDetail | quote`).
- `templates/prometheusrule.yaml`: `range` sobre `severities`; alert
  `ArtifactorImage{{ . | title }}CVEs`; expr sobre
  `artifactor_image_vulnerabilities{severity="..."}` + matchers
  condicionais `,fixed="true"` (fixableOnly), `,namespace=~"..."` e
  `,namespace!~"..."`; `for` do valor; annotations com
  `$labels.severity` e o `humanizeTimestamp` do #7.
- `deploy/deployment.yaml`: env `METRICS_CVE_DETAIL="false"` (paridade
  com o chart).
- `deploy/prometheusrule.yaml.tmpl`: 2 rules fixas (critical/high)
  sobre a contagem, sem matchers extras, `for: 5m`.

### Docs

- READMEs en/es/pt: tabela de métricas (linha do count + nota do
  detail), tabela de flags (`--metrics-cve-detail`), parágrafo dos
  alertas; chart README (valores); AGENTS.md 2/5/11.

## Riscos

- `fixableOnly=true` alerta apenas CVEs **com** fix (`fixed="true"`) —
  semântica do nome; default `false` preserva o comportamento atual.
- Consumidores do `artifactor_image_cve` no deployment instalado (que
  agora vem com detail off) precisam usar a contagem — documentado.
- `severities: []` gera zero rules (válido; operador consciente).

## Testes

- `go test -race -count=1 ./internal/metrics/` + suíte completa.
- `helm template` (defaults e valores alterados) + `promtool check
  rules` nos dois arquivos renderizados; build/vet.
