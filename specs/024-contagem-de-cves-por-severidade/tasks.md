# Tasks: contagem de CVEs por severidade + detail opcional + rules configuráveis (issue #9)

- [x] `specs/024-contagem-de-cves-por-severidade/`: spec.md + plan.md +
      tasks.md
- [x] `internal/metrics/metrics.go`: `New(store, cveDetail)`,
      `vulnerabilityCounts`, gauge `artifactor_image_vulnerabilities`,
      gate do detail
- [x] `internal/metrics/metrics_test.go`: counts + sem detail + render
      atualizado
- [x] `main.go`: flag `--metrics-cve-detail` (env `METRICS_CVE_DETAIL`)
- [x] Chart: values (`metrics.cveDetail`, `prometheusRule.*`), env no
      deployment, prometheusrule.yaml dinâmica; deploy/deployment.yaml +
      prometheusrule.yaml.tmpl
- [x] READMEs en/es/pt + chart README + AGENTS.md
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + `helm template`/`promtool check rules` (helm/promtool
      indisponíveis no sandbox — render do template simulado com as
      funções do Helm e YAML validado por parser)
