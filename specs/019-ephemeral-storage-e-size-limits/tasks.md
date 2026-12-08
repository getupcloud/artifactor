# Tasks: ephemeral-storage + sizeLimit dos emptyDirs (issue #14)

- [x] `specs/019-ephemeral-storage-e-size-limits/`: spec.md + plan.md +
      tasks.md
- [x] `chart/artifactor/values.yaml`: `ephemeral-storage` em resources +
      `persistence.data.sizeLimit`
- [x] `chart/artifactor/templates/deployment.yaml`: `sizeLimit` no
      emptyDir `data`
- [x] `deploy/deployment.yaml`: `ephemeral-storage` 4Gi/12Gi +
      `sizeLimit: 8Gi` no `/data`
- [x] `in_cluster.go`: `podResources` com `ephemeral-storage` +
      `SizeLimit` no emptyDir `data` do pod
- [x] `chart/artifactor/README.md` (dimensionamento + valores) e
      AGENTS.md (2/7/11)
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + smoke (`install --dump`; helm template/kind no
      ambiente com as ferramentas)
