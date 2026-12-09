# Tasks: KEV e EPSS nas CVEs (issue #29)

- [x] `specs/031-kev-epss/`: spec.md + plan.md + tasks.md
- [x] Scanner: campos KEV/EPSS/EPSSPercentile no `CVE` + `cveFromMatch`;
      `cve_test.go`
- [x] API: filtros `kev`/`epssMin`, sort `epss`, colunas CSV;
      `server_test.go`
- [x] UI: badge KEV, coluna EPSS, filtros, sort, snapshot e CSV offline
- [x] Métricas: label `kev` em `artifactor_image_vulnerabilities`;
      `metrics_test.go`
- [x] Chart: `prometheusRule.kevOnly` + template + README; `make manifests`
      idempotente
- [x] Docs: READMEs (en/pt/es) API/UI + AGENTS.md (2/11)
- [x] Verificação: build/vet/test; integração com banco real — 67 CVEs
      com EPSS comparados ao `grype -o json`: 0 divergências; 2 CVEs KEV
      em `golang:1.25` (`kev=true` em ambos)
