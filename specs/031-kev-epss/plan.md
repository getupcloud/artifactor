# Plan: KEV e EPSS nas CVEs (issue #29)

## Design

### Scanner (`internal/scanner/scanner.go`)

```go
// CVE: novos campos (após Matcher):
// KEV is true when the CVE is in CISA's Known Exploited Vulnerabilities
// catalog; EPSS is the probability of exploitation in the next 30 days
// (0..1, 0 = unknown) and EPSSPercentile its percentile rank.
KEV            bool    `json:"kev,omitempty"`
EPSS           float64 `json:"epss,omitempty"`
EPSSPercentile float64 `json:"epssPercentile,omitempty"`
```

`cveFromMatch`: dentro do `if md := m.Vulnerability.Metadata; md != nil`:

```go
c.KEV = len(md.KnownExploited) > 0
if len(md.EPSS) > 0 {
    c.EPSS = md.EPSS[0].EPSS
    c.EPSSPercentile = md.EPSS[0].Percentile
}
```

(O grype já expõe `KnownExploited []KnownExploited` e `EPSS []EPSS` em
`grype/vulnerability.Metadata` — verificado no módulo.)

### API (`internal/api/server.go`)

- `filteredCVEs`: `kevOnly := q.Get("kev") == "1"`; `epssMin` de
  `q.Get("epssMin")` via `strconv.ParseFloat` (inválido → 0, sem erro —
  ou 400? usar 400 para consistência com page/pageSize: `epssMin` inválido
  → 400); filtros: `if kevOnly && !row.KEV { continue }` e
  `if row.EPSS < epssMin { continue }`.
- `cveSortKeys["epss"] = true`; `sortCVEsPage` case "epss": `cmp =
  compare(a.EPSS, b.EPSS)` (float → int via ifs); mensagem de erro do
  sort atualizada.
- CSV: `csvColumns` += `"KEV", "EPSS"`; `writeCVEsCSV` grava
  `strconv.FormatBool(row.KEV)` e EPSS com `strconv.FormatFloat(...,'f',3,64)`
  ("" quando 0? manter 0.000 — simples e determinístico: usar o valor).
  O `/api/cves.csv` usa `filteredCVEs` — filtros novos valem
  automaticamente.

### UI (`web/index.html`)

- Filtros (barra `.filters`): após "Only CVEs with fix":

  ```html
  <label class="cb" title="Show only CVEs in CISA's Known Exploited Vulnerabilities catalog">
    <input type="checkbox" id="kev-filter"> KEV only
  </label>
  <label title="Minimum EPSS probability (0–100%)">EPSS ≥
    <input type="number" id="epss-filter" min="0" max="100" step="1" placeholder="0–100">
  </label>
  ```

- `buildCVEsParams`: `if ($("kev-filter").checked) params.set("kev","1");`
  `const epss = parseFloat($("epss-filter").value); if (!isNaN(epss))
  params.set("epssMin", String(epss/100));`
- Cabeçalho da tabela: `<th data-sort="epss" title="Sort by EPSS">EPSS</th>`
  após Severity; célula: `(c.epss > 0 ? (c.epss*100).toFixed(1) + "%" :
  "—")` com `title="EPSS p<percentile>"` quando percentile > 0.
- Badge KEV na célula do CVE (ao lado do VEX badge):
  `<span class="badge kev" title="CISA Known Exploited Vulnerabilities">KEV</span>`;
  CSS `badge.kev` (fundo âmbar).
- `compareCVEs` case "epss": numérico; `snapshotFilterCVEs`: `kev=1` e
  `epssMin` (comparar `c.epss >= epssMin`).
- CSV offline (`downloadCSVClient`): header + `c.kev` + epss formatado.

### Métricas (`internal/metrics/metrics.go`)

- `imageVulnsDesc` labels += `"kev"` (após `"fixed"`); desc atualizada.
- `vulnCount` += `kev string`; `vulnerabilityCounts`: na dedup por CVE,
  `entry.kev = entry.kev || c.KEV`; buckets chave `{severity, fixed, kev}`;
  emitir `vc.kev` na `MustNewConstMetric`.
- `metrics_test.go`: labels esperadas e buckets com kev.

### Chart

- `values.yaml`: `prometheusRule.kevOnly: false` (comentário: restringe
  os alertas de severidade a CVEs do catálogo KEV da CISA).
- `templates/prometheusrule.yaml`: nos exprs `artifactor_image_vulnerabilities{severity="..."}`
  dos alertas por severidade → `{severity="...",{{ if $.Values.prometheusRule.kevOnly }}kev="true",{{ end }}}`
  (cuidar a vírgula).
- README do chart: linha na tabela.
- `make manifests`: o `deploy/prometheusrule.yaml.tmpl` é gerado com
  defaults (kevOnly=false) → sem mudança; conferir idempotência.

### Docs

- READMEs (en/pt/es): seção API (parâmetros kev/epssMin/sort epss) e UI
  (badge/coluna/filtros).
- AGENTS.md: seção 2 (endpoints /api/cves*, métricas kev, chart
  prometheusRule.kevOnly), seção 11.

## Testes

- `cve_test.go`: projeção KEV/EPSS/percentile com e sem metadata.
- `server_test.go`: filtros `kev`/`epssMin`, sort `epss`, colunas CSV.
- `metrics_test.go`: label `kev` e agregação OR.
- Integração (manual, banco real): scan do `golang:1.25-alpine` →
  conferir linhas com `kev=true`/EPSS e comparar EPSS com o grype JSON
  exportado (`--export-grype`) para os mesmos IDs.

## Fora de escopo

- KEV/EPSS no grype JSON exportado (o grype já os inclui).
- Filtros de risco compostos (risk score) — ideia futura.
- Série por-CVE com label kev (`artifactor_image_cve` fica como está).
