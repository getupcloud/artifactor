# Tasks: métricas de self-health + meta-alertas (issue #10)

- [x] `specs/025-self-health-metricas/`: spec.md + plan.md + tasks.md
- [x] `go.mod`: `github.com/prometheus/client_golang` (direto)
- [x] `internal/scanner/store.go`: instrumentos do Store, `FinishScan(result)`,
      `SetStats` acumula erros por registry, hooks do DB,
      `MetricsCollectors()` + testes (`TestScanLifecycleMetrics`,
      `TestRegistryErrorAccumulation`, `TestDBMetrics`)
- [x] `internal/metrics/metrics.go`: `New(store, cveDetail, version)` com
      registry (Go/process collectors, instrumentos do Store, build_info)
      + `storeCollector` (séries scrape-time); `metrics_test.go` atualizado
      + novos testes
- [x] `main.go`: `metrics.New(..., version)`, `FinishScan(scanResult(err))`,
      hooks do DB (Built + falhas de update)
- [x] Chart: `prometheusRule.dbStaleAfter`/`registryErrorRatio` + 4
      meta-alertas na prometheusrule.yaml (NoRecentScan condicionado a
      `scanInterval`); `deploy/prometheusrule.yaml.tmpl` (3 regras fixas +
      NoRecentScan comentado)
- [x] READMEs en/es/pt + chart README + AGENTS.md (seções 2/11)
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + validação do render das rules (simulação + YAML)
