# Tasks: single source of truth para deploy/ e o Helm chart (issue #25)

- [x] `specs/027-single-source-of-truth-manifests/`: spec.md + plan.md +
      tasks.md
- [x] ADR-0006 (opção 1 Generate)
- [x] Chart: `imagePullSecret.name`/`dockerconfigjsonBase64`,
      `installPlaceholders`, `createNamespace` + `namespace.yaml`;
      deployment/secret/prometheusrule ajustados
- [x] `scripts/generate-manifests.sh` + `make manifests`; rodar e
      revisar o `deploy/` gerado; `make bump`/`make logs` ajustados
- [x] CI: job `manifests` no workflow test (helm pinado + diff gate)
- [x] `install.go`: comentário do embed atualizado (mecânica intacta);
      `install_test.go` verde
- [x] Docs: AGENTS.md (2/4/11), README + chart README (nota do gerado)
- [x] `helm lint`, idempotência do `make manifests`, `make build`,
      `go vet`, `make test`
