# Tasks: seletor de namespaces na UI (multi-select)

- [x] `k8s.Client.Namespaces(ctx) ([]string, error)` com teste unitário (fake clientset)
- [x] `clusters.Manager`: `nsSelected []string`, `SelectNamespaces`,
      `SelectedNamespaces`, `ScanNamespaces(cli)`; reset em
      `Select`/`SetContext`/`Remove`; testes
- [x] `scanner.RunOnce(ctx, client, namespaces)` (default = `Options.Namespaces`);
      atualizar os 3 call sites (api, main runScan, export)
- [x] `api.Options.Namespaces` + `GET /api/clusters/namespaces` e
      `POST /api/clusters/namespace` (intersecção com a flag, 400/503, limpa
      resultados); testes de handler
- [x] `handleScan` passa `mgr.ScanNamespaces(...)`; `main.go` repassa a flag ao
      `api.New` e usa o helper no runScan
- [x] SPA: picker "Namespace" na cluster bar (painel de checkboxes, apply,
      disable em scan/histórico, reset ao trocar cluster/context)
- [x] RBAC: `namespaces` (get/list) no ClusterRole do chart (scope cluster);
      `make manifests`; `helm lint`
- [x] Docs: AGENTS.md (seções 2/5/11), CHANGELOG `[Unreleased]`
- [x] `go build`, `go vet` (+ `-tags integration`), `make test` verdes
