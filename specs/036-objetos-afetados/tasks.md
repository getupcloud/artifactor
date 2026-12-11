# Tasks: recursos afetados por CVEs

- [x] `internal/k8s`: `jobOwners` (list batch/v1 Jobs, chain Job → CronJob)
      + `controllerFor(pod, rsOwners, jobOwners)` + `Discover`
- [x] `internal/k8s/k8s_test.go`: casos Job → CronJob / Job solto /
      Discover com Jobs
- [x] `internal/api`: `affectedResources` + `GET /api/affected-resources` +
      rota no Handler
- [x] `internal/api/server_test.go`: testes do endpoint (agregação, dedup,
      filtros, kinds ignorados, sem instances, ordenação)
- [x] Chart: `jobs` no ClusterRole; `make manifests` (deploy/ regenerado,
      idempotente)
- [x] SPA: botão "Affected Resources" + diálogo (URL no topo, lista
      expansível) + caminho offline (snapshotAPI/historyDataPaths)
- [x] AGENTS.md (seções 2/11) + CHANGELOG `[Unreleased]`
- [x] `make vet`, `go vet -tags integration ./...`, `make test` verdes
