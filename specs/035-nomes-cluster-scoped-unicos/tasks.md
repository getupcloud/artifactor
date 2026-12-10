# Tasks: nomes únicos dos recursos cluster-scoped (issue #20)

- [x] `_helpers.tpl`: helper `artifactor.clusterScopedName`
- [x] `values.yaml`: `rbac.create: true` documentado
- [x] `clusterrole.yaml`/`clusterrolebinding.yaml`: gate `rbac.create` +
      nomes/roleRef via helper
- [x] `scc.yaml`: gate `rbac.create` + nomes/referências via helper
- [x] `role.yaml`: gate `rbac.create` (fail da lista vazia dentro do gate)
- [x] `install.go`: substituição `artifactor-artifactor` →
      `<namespace>-artifactor`; `install_test.go` atualizado (+ caso
      namespace customizado)
- [x] `make manifests` (deploy/ regenerado) + `helm lint` + renders
      (`team-a`/`team-b` sem colisão; `rbac.create=false` sem RBAC)
- [x] Docs: README do chart (RBAC/Upgrading), AGENTS.md, CHANGELOG
- [x] `go build`, `go vet`, `make test` verdes
