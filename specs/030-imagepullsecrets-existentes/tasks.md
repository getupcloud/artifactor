# Tasks: imagePullSecrets existentes no chart (issue #19)

- [x] `specs/030-imagepullsecrets-existentes/`: spec.md + plan.md + tasks.md
- [x] `values.yaml`: `imagePullSecrets: []` + comentário do
      `imagePullSecret` apontando a alternativa
- [x] Helper `artifactor.imagePullSecretNames` (_helpers.tpl) +
      `deployment.yaml` usando o helper (união deduplicada)
- [x] README do chart: linha na tabela + exemplo recomendando
      `imagePullSecrets`
- [x] `make manifests` (regenerar `deploy/`), idempotência, `helm lint`,
      renders manuais dos casos de aceite
- [x] `make test` (install_test.go) + AGENTS.md seção 2
