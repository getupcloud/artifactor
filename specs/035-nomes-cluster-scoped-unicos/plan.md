# Plan: nomes únicos dos recursos cluster-scoped (issue #20)

## Arquitetura

- `_helpers.tpl`: novo `artifactor.clusterScopedName` =
  `printf "%s-%s" .Release.Namespace (include "artifactor.fullname" .)`
  com `trunc 63 | trimSuffix "-"`.
- `clusterrole.yaml`/`clusterrolebinding.yaml`: nomes e roleRef usam o
  helper; corpo condicionado a `.Values.rbac.create`.
- `scc.yaml`: condicionado a `and .Values.rbac.create
  .Values.openshift.enabled`; SCC, ClusterRole/CRB `-scc` e referências
  (`resourceNames`, roleRef) usam `clusterScopedName` (+ sufixo `-scc`).
- `role.yaml`: condicionado a `and .Values.rbac.create (eq scope
  namespaced)`; o `fail` de lista vazia fica dentro do gate (sem RBAC a
  renderizar, lista vazia é válida). Nomes continuam `fullname`
  (namespaced, não colidem).
- `install.go`: em `renderManifests`, junto da substituição de namespace,
  `bytes.ReplaceAll(data, "artifactor-artifactor", namespace+"-artifactor")`
  — cobre ClusterRole/CRB e os `-scc` (substring). `install_test.go`
  atualizado (nomes `-scc` novos + teste com namespace customizado).
- `deploy/` regenerado via `make manifests` (helm v3.19.4).

## Riscos

- Renomeação no upgrade: o Helm deleta os objetos antigos (labels
  `meta.helm.sh/*`) e cria os novos; documentar no README "Upgrading".
  No caminho `install`, um uninstall da versão nova não remove o
  ClusterRole antigo (`name: artifactor`) de instalações anteriores —
  nota nas release notes.
- O replace do `install` é uma substituição textual sobre os manifests
  gerados: seguro porque a string `artifactor-artifactor` só aparece nos
  nomes cluster-scoped.
