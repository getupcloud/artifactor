# Spec: KEV e EPSS nas CVEs (issue #29)

## O quê

CVEs da mesma severidade parecem igualmente urgentes; um cluster típico tem
centenas de high/critical e a maioria nunca é explorada. Duas fontes
públicas separam risco real de ruído — e o banco v6 do grype **já carrega
ambas** no metadata das vulnerabilidades:

- **KEV** — catálogo de vulnerabilidades conhecidamente exploradas da CISA
  (`KnownExploited` no metadata do grype).
- **EPSS** — probabilidade de exploração nos próximos 30 dias
  (`EPSS[0].EPSS` + `EPSS[0].Percentile`).

1. `CVE` ganha `KEV bool`, `EPSS float64` e `EPSSPercentile float64`,
   preenchidos em `cveFromMatch` a partir do metadata do grype.
2. API: filtros `kev=1` e `epssMin=<0..1>` em `/api/cves` e
   `/api/cves-page` (e, por tabela, no `/api/cves.csv`); sort `epss`.
3. UI: badge KEV na célula do CVE, coluna EPSS (sortável), filtros
   "KEV only" e "EPSS ≥ x%" — tudo client-side no snapshot exportado
   também; CSV (servidor e offline) com colunas KEV e EPSS.
4. Métricas: label `kev="true|false"` em
   `artifactor_image_vulnerabilities` (OR entre matches na dedup por CVE)
   e `prometheusRule.kevOnly` no chart (filtra os alertas de severidade
   por `kev="true"`).

## Por quê

Priorização por exploração real permite triagem (KEV primeiro) e reduz o
ruído dos alertas (kevOnly) sem perder severidade como critério base.

## Requisitos

1. **Scanner** (`internal/scanner/scanner.go`): campos novos no struct
   `CVE` com tags `json:"kev,omitempty"` etc.; `cveFromMatch` lê
   `md.KnownExploited` (KEV = não-vazio) e `md.EPSS[0]` (EPSS +
   Percentile) — o metadata pode ser nil (campos ficam zero).
2. **API** (`internal/api/server.go`): `filteredCVEs` aplica `kev=1` (só
   KEV) e `epssMin=<float>` (EPSS ≥ valor; inválido → 400); sort `epss`
   (numérico) em `cveSortKeys`/`sortCVEsPage`; CSV ganha colunas `KEV` e
   `EPSS` (server-side; EPSS com 3 casas).
3. **UI** (`web/index.html`): coluna `EPSS` (`data-sort="epss"`,
   percentual com percentile no tooltip), badge `KEV` ao lado do ID do
   CVE (CSS `badge.kev`), filtros checkbox "KEV only" + input "EPSS ≥ %"
   (converte para `epssMin` 0..1), `compareCVEs`/`snapshotFilterCVEs`/
   `buildCVEsParams` estendidos, CSV offline com as novas colunas.
4. **Métricas** (`internal/metrics/metrics.go`):
   `artifactor_image_vulnerabilities` ganha label `kev` (dedup por CVE:
   KEV = OR dos matches); testes atualizados.
5. **Chart**: `prometheusRule.kevOnly` (default `false`) — os exprs dos
   alertas de severidade (`ArtifactorImage*CVEs`) ganham `kev="true"`
   quando ligado; README do chart; `make manifests` (o tmpl gerado do
   `install` não muda — default false).
6. **Docs**: READMEs (en/pt/es) — seções de API e UI; AGENTS.md
   (endpoints da API, métricas, valores do chart, concluídos).

## Critérios de aceite

- Uma CVE KEV conhecida numa imagem de teste aparece com `kev` em
  `/api/cves`, no badge da UI e no CSV.
- Os valores de EPSS batem com o `grype -o json` para a mesma imagem e
  banco (o metadata vem da mesma fonte).
- Filtros e sort funcionam no servidor **e** no snapshot exportado.
- READMEs (3 idiomas) e AGENTS.md atualizados.

## Riscos

- **Cardinalidade das métricas**: label `kev` dobra as séries de
  `artifactor_image_vulnerabilities` (baixa cardinalidade; aceitável).
- **EPSS ausente**: CVEs sem entrada EPSS ficam com 0 — o filtro
  `epssMin > 0` as exclui (semântica documentada).
- **Formato do sort EPSS**: asc/desc numérico, ties pelo default.
