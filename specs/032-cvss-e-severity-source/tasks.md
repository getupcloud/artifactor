# Tasks: CVSS e origem da severidade nas CVEs (issue #41)

- [x] `specs/032-cvss-e-severity-source/`: spec.md + plan.md + tasks.md
- [x] Scanner: tipos `CvssEntry`/`SeveritySource` + campos no `CVE`; lookup
      com cache; `cveFromMatch`/`applyVex`/`matchCVEs`/`ReprocessVex`
- [x] Scanner: `cve_test.go` — CVSS presente/ausente, match normalizado,
      distro com severity de vendor
- [x] API: colunas CSV append-only + `server_test.go`
- [x] UI: bloco CVSS/severity source na expansão + CSV offline do snapshot
- [x] Docs: READMEs (en/pt/es) + AGENTS.md + CHANGELOG `[Unreleased]`
- [x] Verificação: build/vet/test
