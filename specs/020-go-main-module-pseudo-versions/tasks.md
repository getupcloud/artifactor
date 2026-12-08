# Tasks: módulos principais Go com pseudo-versão — visibilidade + opt-in

- [x] `specs/020-go-main-module-pseudo-versions/`: spec.md + plan.md +
      tasks.md
- [x] `internal/scanner/scanner.go`: `Options.GoMainModulePseudoVersions`,
      `defaultMatchers(allow)`, `UnevaluatedPackage`, `Result.Unevaluated` +
      `Summary.UnevaluatedPackages`, helpers de detecção, hooks em
      `scanImage`/`scanSBOMFile`, log de resumo
- [x] `internal/scanner/unevaluated_test.go`: detecção (pseudo/devel/
      dependência/não-Go/semver/flag on-off)
- [x] `internal/api/server_test.go`: `/api/images` expõe
      `unevaluatedPackages`
- [x] `main.go`: flag/env, repasse server + `runExport` +
      `inClusterOpts`/`scanPodArgs`
- [x] Chart: `goMainModulePseudoVersions` + env no template + README;
      `deploy/deployment.yaml` env `GO_MAIN_MODULE_PSEUDO_VERSIONS`
- [x] SPA: badge "K not evaluated" + tooltip + CSS
- [x] READMEs en/es/pt (tabela de flags) + AGENTS.md
- [x] `make build`, `go vet ./...`, `go vet -tags integration ./...`,
      `make test` + JS check + smoke (`install --dump`, `scan --help`; o
      smoke com `coredns/coredns:v1.14.6` real fica para o ambiente com
      banco grype e rede de registry)
