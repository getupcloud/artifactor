# Tasks: modo RBAC namespaced no chart (issue #4)

- [x] `specs/021-rbac-namespaced/`: spec.md + plan.md + tasks.md
- [x] `chart/artifactor/values.yaml`: `rbac.scope` + `rbac.namespaces`
- [x] `chart/artifactor/templates/clusterrole.yaml`: regras condicionais
      (saída idêntica no modo cluster — verificado com diff do render)
- [x] `chart/artifactor/templates/role.yaml` (novo): Role+RoleBinding
      por namespace + `fail` da lista vazia (o `required` do sprig não
      trata slice vazio)
- [x] `chart/artifactor/templates/deployment.yaml`: env `NAMESPACE` no
      modo namespaced
- [x] `chart/artifactor/README.md`: tabela + seção "RBAC modes"
- [x] READMEs en/es/pt (seção RBAC) + AGENTS.md
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test`; `helm template` validado nos 3 cenários (helm 3.18.4
      baixado no sandbox: cluster default idêntico ao anterior /
      namespaced {a,b} renderiza roles + NAMESPACE / lista vazia falha);
      teste em kind fica para o ambiente com cluster
