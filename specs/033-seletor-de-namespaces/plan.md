# Plan: seletor de namespaces na UI (multi-select)

## Arquitetura

O estado da seleção vive no registro de clusters (como o cluster/context
selecionados) — ele já centraliza o "alvo do scan" e os endpoints
`/api/clusters/*` já seguem o padrão seleção+limpeza de resultados.

- `k8s.Client.Namespaces(ctx)` — `CoreV1().Namespaces().List` cluster-wide,
  nomes ordenados (novo método).
- `clusters.Manager` — campo `nsSelected []string` + `SelectNamespaces`
  (vazio = todos), `SelectedNamespaces` e `ScanNamespaces(cli)` (o helper
  que devolve a restrição efetiva do próximo scan: o conjunto selecionado,
  ou a lista CLI); `Select`/`SetContext`/`Remove` (do selecionado) resetam
  para nil.
- `scanner.RunOnce(ctx, client, namespaces)` — novo parâmetro; vazio/nil cai
  no default `Options.Namespaces` (CLI). Call sites: `api.handleScan`,
  `main.go` runScan (interval/on-start) e o export one-shot (passa nil).
- `api.Options.Namespaces []string` — a lista da flag (para intersecção e
  validação). Novos handlers:
  - `GET /api/clusters/namespaces` — flag setada → responde a própria flag
    (sem tocar no cluster); senão lista via `Clusters.SelectedClient()`
    (`k8s.Client.Namespaces`) com timeout de 10s; erro → 503 `{error}`.
    Resposta `{namespaces, selected}`.
  - `POST /api/clusters/namespace` — body `{names: []}`; valida cada nome
    contra a mesma lista do GET (subconjunto); 400 fora da lista; seleciona
    e `Store.SetImages(nil)`.
- `handleScan` — `RunOnce(scanCtx, client, mgr.ScanNamespaces(opts.Namespaces))`.
- SPA (`web/index.html`) — picker "Namespace" na cluster bar: botão que abre
  um painel com checkboxes ("All namespaces" + um por namespace) e botão
  Apply; `loadNamespaces()` chamada no load inicial e ao trocar
  cluster/context (guarda a chave cluster|context para não refetchar no
  poll); apply faz o POST, limpa `state.selected`/`expanded` e chama
  `poll()`; picker desabilitado durante scan/histórico.

## RBAC (chart)

`clusterrole.yaml` no bloco `rbac.scope=cluster` ganha:

```yaml
  - apiGroups: [""]
    resources: ["namespaces"]
    verbs: ["get", "list"]
```

`deploy/` regenerado com `make manifests` (helm v3.19.4 pinado; o sandbox tem
helm). No scope `namespaced` nada muda (a env `NAMESPACE` cobre o seletor).

## Riscos

- Listagem de namespaces é uma chamada a mais por troca de cluster/context
  (não por poll — o SPA guarda a chave cluster|context e só refetcha quando
  muda).
- Em clusters com RBAC restrito a listagem falha → degrade controlado
  (só "All namespaces" + hint), o scan não é afetado.
- `RunOnce` ganha um parâmetro: os três call sites são internos ao repo
  (nenhum binário externo); testes de scanner não chamam `RunOnce`.
