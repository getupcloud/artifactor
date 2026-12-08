# Tasks: remover `last_scan` das séries + gauge de timestamp (issue #7)

- [x] `specs/022-metrica-last-scan-timestamp/`: spec.md + plan.md +
      tasks.md
- [x] `internal/metrics/metrics.go`: sem `last_scan`, gauge
      `artifactor_image_last_scan_timestamp_seconds`, HELP atualizado
- [x] `internal/metrics/metrics_test.go`: render sem `last_scan` +
      timestamp presente/ausente + estabilidade entre rescans
- [x] `chart/artifactor/templates/prometheusrule.yaml` +
      `deploy/prometheusrule.yaml.tmpl`: `by` sem `last_scan` +
      `humanizeTimestamp` no description
- [x] READMEs en/es/pt (tabela de métricas) + AGENTS.md (seção 2)
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + `promtool check rules` (promtool 3.6.0 baixado no
      sandbox: chart renderizado e .tmpl passam com 2 rules cada)
