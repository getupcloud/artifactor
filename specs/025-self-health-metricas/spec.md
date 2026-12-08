# Spec: métricas de self-health + meta-alertas (issue #10)

## O quê

1. Adotar `github.com/prometheus/client_golang` no endpoint `/metrics`
   (collectors padrão de Go runtime e processo + um collector
   customizado que continua renderizando as métricas derivadas do Store
   a cada scrape — nomes e semântica dos `artifactor_image_*` existentes
   inalterados).
2. Novas métricas de self-health:

   | Métrica | Tipo |
   |---|---|
   | `artifactor_build_info{version,goversion}` | gauge = 1 |
   | collectors padrão Go runtime + processo | padrão |
   | `artifactor_scan_runs_total{result="success\|error\|canceled"}` | counter |
   | `artifactor_scan_duration_seconds` | histogram |
   | `artifactor_scan_in_progress` | gauge |
   | `artifactor_last_successful_scan_timestamp_seconds` | gauge |
   | `artifactor_image_scan_errors_total{registry}` | counter |
   | `artifactor_registry_scan_error_ratio{registry}` | gauge (último scan) |
   | `artifactor_grype_db_built_timestamp_seconds` | gauge |
   | `artifactor_grype_db_update_failures_total` | counter |

3. Meta-alertas na PrometheusRule (chart configurável + tmpl do
   `install` com defaults fixos):
   - `ArtifactorNoRecentScan`: sem scan bem-sucedido há 2× o
     `scanInterval` (só renderizado quando `scanInterval > 0`).
   - `ArtifactorGrypeDBStale`: banco built há mais de
     `prometheusRule.dbStaleAfter` segundos (default 259200 = 3 dias).
   - `ArtifactorRegistryErrors`: taxa de erro de acesso de um registry
     acima de `prometheusRule.registryErrorRatio` (default 0.2).
   - `ArtifactorDown`: `up == 0` no job do ServiceMonitor.

## Por quê

O artifactor não exporta nada sobre a própria saúde: um scanner
quebrado (download do banco falhando, auth de registry quebrada, scans
travados) parece exatamente um cluster sem vulnerabilidades. Também não
há métricas de runtime/processo Go — importantes para um processo que
pode usar até 4 GiB de memória.

## Requisitos

1. `internal/scanner/store.go`: o Store vira o dono dos instrumentos de
   ciclo de vida do scan (criados em `NewStore`, registrados pelo
   handler de métricas): `TryStartScan` marca o início (gauge
   in_progress deriva de `scanning`), `FinishScan(result string)` grava
   `scan_runs_total{result}`, observa `scan_duration_seconds` (buckets
   de 30s a 1h), define `last_successful_scan` quando `result="success"`
   e limpa o estado atual; `SetStats` acumula
   `image_scan_errors_total{registry}` dos `stats.Registries`;
   `SetGrypeDBBuilt`/`IncDBUpdateFailures` alimentam as métricas do
   banco. `MetricsCollectors()` expõe os instrumentos para registro.
2. `internal/metrics/metrics.go`: `New(store, cveDetail, version)`
   monta um `prometheus.Registry` com GoCollector + ProcessCollector,
   os instrumentos do Store, o gauge `artifactor_build_info` e um
   collector customizado (`storeCollector`) que emite por scrape as
   séries `artifactor_image_*` atuais (mesmos nomes/labels/regras de
   dedup/VEX/detail) + `artifactor_scan_in_progress`,
   `artifactor_last_successful_scan_timestamp_seconds`,
   `artifactor_registry_scan_error_ratio{registry}` e
   `artifactor_grype_db_built_timestamp_seconds`. Handler 404 fora de
   `/metrics` (comportamento atual preservado).
3. `main.go`: passa `version` ao `metrics.New`; o resultado do scan
   (`success`/`error`/`canceled` a partir do erro de `RunOnce`) vai ao
   `FinishScan`; hooks do banco (Built após init/refresh, falhas de
   update) alimentam o Store.
4. Chart: `prometheusRule.dbStaleAfter` (259200) e
   `prometheusRule.registryErrorRatio` (0.2); template de rule dinâmico
   com as 4 meta-alertas (NoRecentScan condicionado a
   `scanInterval > 0`, threshold 2× o intervalo; Down usa
   `up{job=~"serviceMonitor/<ns>/<fullname>/.+"}`);
   `deploy/prometheusrule.yaml.tmpl` com as 3 regras fixas (NoRecentScan
   comentada: o caminho do `install` não configura intervalo) + defaults
   fixos.
5. Docs: tabelas de métricas dos READMEs en/es/pt (novas métricas + nota
   dos collectors padrão), README do chart (valores novos + nota do
   NoRecentScan), AGENTS.md (seção 2 — a nota "sem lib externa" muda;
   seção 11).

## Critérios de aceite

- `promtool check metrics` passa no `/metrics` (exposition do
  client_golang); nomes/semântica dos `artifactor_image_*` inalterados.
- Testes unitários cobrem os contadores nos caminhos success, error e
  cancel (`Store.TryStartScan`/`FinishScan`/`CancelScan`), o acúmulo de
  erros por registry e as séries scrape-time novas.
- `promtool check rules` passa nos renders (chart + tmpl); valores
  (`dbStaleAfter`, `registryErrorRatio`, `scanInterval`) alteram as
  expressões renderizadas; com `scanInterval: 0` o NoRecentScan não é
  renderizado.
- Docs atualizados nos três READMEs, no README do chart e no AGENTS.md.
