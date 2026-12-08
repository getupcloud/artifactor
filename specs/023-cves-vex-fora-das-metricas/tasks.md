# Tasks: CVEs suprimidas por VEX fora das métricas e dos alertas (issue #8)

- [x] `specs/023-cves-vex-fora-das-metricas/`: spec.md + plan.md +
      tasks.md
- [x] `internal/metrics/metrics.go`: `splitVexSuppressed` + gauge
      `artifactor_image_cve_vex_suppressed` + HELP/TYPE
- [x] `internal/metrics/metrics_test.go`: render com CVE suprimida +
      reflexo do `ReplaceCVEs` (reprocess VEX) sem rescan
- [x] READMEs en/es/pt (seção VEX) + AGENTS.md
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test`
