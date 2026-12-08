# Tasks: root filesystem read-only + runAsGroup no chart/deployment/pod

- [x] `specs/018-readonly-root-filesystem/`: spec.md + plan.md + tasks.md
- [x] `chart/artifactor/values.yaml`: `runAsGroup`, `readOnlyRootFilesystem`,
      `persistence.tmp.sizeLimit`
- [x] `chart/artifactor/templates/deployment.yaml`: env `TMPDIR`, volume
      `tmp` + mount `/tmp`
- [x] `chart/artifactor/templates/scc.yaml`: `readOnlyRootFilesystem: true`
      + descrição
- [x] `deploy/deployment.yaml`: `runAsGroup`, `readOnlyRootFilesystem`,
      env `TMPDIR`, volume `tmp` + mount `/tmp` (markers do DB CA intactos)
- [x] `deploy/openshift.yaml.tmpl`: `readOnlyRootFilesystem: true` +
      descrição
- [x] `in_cluster.go` (`buildScanPod`): `RunAsGroup`, `ReadOnlyRootFilesystem`,
      volume `tmp` + mount `/tmp`, env `TMPDIR`
- [x] `chart/artifactor/README.md` + AGENTS.md (valores novos / concluídos)
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + smoke (`install --dump` render; helm template/trivy/kind
      ficam para o ambiente com as ferramentas)
