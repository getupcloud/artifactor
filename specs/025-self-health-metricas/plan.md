# Plan: métricas de self-health + meta-alertas (issue #10)

## Design

### `internal/scanner/store.go` (+ `store_test.go`)

- Import de `github.com/prometheus/client_golang/prometheus`.
- Novos campos do `Store` (criados em `NewStore`):
  - `scanRunsTotal *prometheus.CounterVec` — `artifactor_scan_runs_total`,
    label `result`;
  - `scanDuration prometheus.Histogram` — `artifactor_scan_duration_seconds`,
    buckets `{30, 60, 120, 300, 600, 900, 1800, 3600}`;
  - `imageScanErrors *prometheus.CounterVec` —
    `artifactor_image_scan_errors_total`, label `registry`;
  - `dbUpdateFailures prometheus.Counter` —
    `artifactor_grype_db_update_failures_total`;
  - `lastSuccessfulScan *time.Time` e `grypeDBBuilt *time.Time` (estado
    puro, emitido como const metric no scrape).
- `TryStartScan` não muda (o gauge `scan_in_progress` deriva de
  `scanning` no scrape); `FinishScan` ganha o parâmetro `result string`
  (`success`/`error`/`canceled`): incrementa `scanRunsTotal.WithLabelValues(result)`,
  observa a duração (`time.Since(scanStartedAt)`), grava
  `lastSuccessfulScan` quando `success` e mantém a limpeza atual;
  `CancelScan` continua só marcando `cancelling` (o resultado chega pelo
  `FinishScan("canceled")` do caller).
- `SetStats` acumula `imageScanErrors.WithLabelValues(rs.Registry).Add(rs.Errors)`.
- Novos: `SetGrypeDBBuilt(*time.Time)`, `GrypeDBBuilt()`,
  `IncDBUpdateFailures()`, `LastSuccessfulScan()` e
  `MetricsCollectors() []prometheus.Collector` (registro pelo handler).
- Testes: `TestScanLifecycleMetrics` (success/error/canceled via
  TryStartScan/FinishScan/CancelScan + histogram count e
  last_successful_scan), `TestRegistryErrorAccumulation`
  (SetStats 2× soma o counter) e `TestDBMetrics` (built + failures) —
  leitura via `prometheus/testutil`.

### `internal/metrics/metrics.go` (+ `metrics_test.go`)

- `New(store *scanner.Store, cveDetail bool, version string) *Handler`:
  - `prometheus.NewRegistry()` + registro de
    `collectors.NewGoCollector()`, `collectors.NewProcessCollector(...)`,
    `store.MetricsCollectors()...`, `buildInfoVec` (gauge
    `artifactor_build_info{version,goversion}` com
    `goversion = runtime.Version()`) e o `storeCollector`.
  - `ServeHTTP`: 404 fora de `/metrics` (comportamento atual);
    `promhttp.HandlerFor(registry, promhttp.HandlerOpts{})` no resto.
- `storeCollector` (Describe/Collect): emite por scrape, com
  `MustNewConstMetric` e descriptors com labels em ordem alfabética
  (output determinístico):
  - `artifactor_image_status`, `artifactor_image_vulnerabilities`,
    `artifactor_image_cve` (detail), `artifactor_image_cve_vex_suppressed`
    (detail) e `artifactor_image_last_scan_timestamp_seconds` — mesma
    lógica de hoje (Snapshot, splitVexSuppressed, vulnerabilityCounts);
  - `artifactor_scan_in_progress` (1/0 de `store.IsScanning()`);
  - `artifactor_last_successful_scan_timestamp_seconds` (omitida quando
    nunca houve sucesso);
  - `artifactor_registry_scan_error_ratio{registry}` (de
    `store.Stats().Registries`);
  - `artifactor_grype_db_built_timestamp_seconds` (omitida quando nil).
- `ParseListen`/`splitImageRef`/helpers de dedup permanecem; as funções
  `formatSample*`/`escapeLabel` saem (o client_golang faz a exposition).
- Testes: `New(store, ..., "test")`; `TestRender` etc. passam a usar
  contains/parse do corpo (o corpo agora inclui `go_*`/`process_*`);
  novos `TestSelfHealthSeries` (in_progress/last_successful/registry
  ratio/db built) e o no-detail existente segue valendo.

### `main.go`

- `metrics.New(store, *metricsCVEDetail, version)`.
- `runScan`: o goroutine chama `store.FinishScan(scanResult(err))` com
  `scanResult(err) = success | error | canceled`
  (`errors.Is(err, context.Canceled)` → canceled; `err != nil` → error).
- Banco: após `NewProvider` ok → `store.SetGrypeDBBuilt(status.Built)`
  (quando não-nil); `dbErr != nil && status.Error != ""` →
  `store.IncDBUpdateFailures()`; em `doDBRefresh`: erro →
  `IncDBUpdateFailures()`, sucesso → `SetGrypeDBBuilt(status.Built)`.

### Chart / deploy

- `values.yaml`: `prometheusRule.dbStaleAfter: 259200` (3 dias) e
  `prometheusRule.registryErrorRatio: 0.2`.
- `templates/prometheusrule.yaml`: após as rules de severidade, no mesmo
  grupo:
  - `ArtifactorNoRecentScan` — só com `gt (.Values.scanInterval | int) 0`;
    expr `(time() - artifactor_last_successful_scan_timestamp_seconds) >
    {{ mul 2 (.Values.scanInterval | int) }}`;
  - `ArtifactorGrypeDBStale` — expr `(time() -
    artifactor_grype_db_built_timestamp_seconds) >
    {{ $.Values.prometheusRule.dbStaleAfter }}`;
  - `ArtifactorRegistryErrors` — expr
    `artifactor_registry_scan_error_ratio >
    {{ $.Values.prometheusRule.registryErrorRatio }}`;
  - `ArtifactorDown` — expr `up{job=~"serviceMonitor/{{
    .Release.Namespace }}/{{ include "artifactor.fullname" . }}/.+"} == 0`;
  - todas `for: {{ $.Values.prometheusRule.for }}`, label
    `severity: warning`, annotations com `humanizeDuration`/
    `humanizePercentage`.
- `deploy/prometheusrule.yaml.tmpl`: as 3 regras fixas (stale 259200,
  ratio 0.2, down `serviceMonitor/artifactor/artifactor/.+`, `for: 5m`)
  + bloco comentado do NoRecentScan explicando que o caminho do
  `install` não configura `SCAN_INTERVAL` (o chart o renderiza quando
  `scanInterval > 0`).
- `install_test.go`: asserts do tmpl continuam válidos (as duas rules de
  severidade inalteradas).

### Docs

- READMEs en/es/pt: linhas novas na tabela de métricas (+ nota dos
  collectors padrão) e parágrafo dos meta-alertas; README do chart:
  `prometheusRule.dbStaleAfter`/`registryErrorRatio` + nota do
  NoRecentScan/scanInterval; AGENTS.md seções 2 e 11.

## Riscos

- A exposition muda de formato (o client_golang ordena famílias por
  nome e aplica escaping próprio): os testes que comparavam o corpo
  byte a byte passam a validar por conteúdo; nomes/labels das
  `artifactor_image_*` seguem idênticos.
- O job do ServiceMonitor no `up` tem formato do prometheus-operator
  (`serviceMonitor/<ns>/<nome>/<porta-ou-índice>`): o regex `.+` no
  último segmento absorve a variação.
- `FinishScan` muda de assinatura — callers atualizados (main.go e
  testes do store).

## Testes

- `go test -race -count=1 ./...`; build/vet.
- `promtool check metrics`/`promtool check rules` indisponíveis no
  sandbox — exposition gerada pelo client_golang (garantida válida) e
  render das rules validado por simulação + parser YAML, como na #024.
