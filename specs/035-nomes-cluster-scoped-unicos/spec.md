# Spec: nomes únicos dos recursos cluster-scoped do chart (issue #20)

## O quê

Os recursos cluster-scoped do chart (ClusterRole, ClusterRoleBinding e o
SCC do OpenShift) passam a ser nomeados com um helper que inclui o
**namespace do release**: `artifactor.clusterScopedName` =
`<namespace>-<fullname>` (truncado em 63 chars). Instalar o mesmo release
em dois namespaces deixa de colidir — cada release gerencia seus próprios
objetos cluster-scoped.

O chart também ganha `rbac.create: true`: quando `false`, nenhum objeto de
RBAC é renderizado (ClusterRole/ClusterRoleBinding/SCC e os Role/
RoleBinding do modo namespaced) — para clusters onde o RBAC é
pré-provisionado fora do chart.

## Por quê

Hoje os nomes vêm só do `fullname`, que não inclui o namespace. Dois
releases com o mesmo nome em namespaces diferentes (ex.: instâncias por
time, ou um teste ao lado do real) gerenciam o **mesmo** ClusterRole/
ClusterRoleBinding/SCC — o segundo install falha com erro de ownership do
Helm (ou, com `--take-ownership`, rebind o RBAC do primeiro para o SA do
segundo).

## Requisitos

1. Helper `artifactor.clusterScopedName` = `<namespace>-<fullname>`
   truncado em 63 chars, usado em todos os objetos cluster-scoped:
   ClusterRole, ClusterRoleBinding (nome + roleRef) e SCC + ClusterRole/
   ClusterRoleBinding `-scc` (nomes + referências). Os recursos namespaced
   (Service, Deployment, SA, Role/RoleBinding por namespace) mantêm o
   `fullname`.
2. `rbac.create: true` (default): `false` não renderiza ClusterRole,
   ClusterRoleBinding, SCC nem Role/RoleBinding (o `fail` de
   `rbac.scope=namespaced` com lista vazia só vale quando `create=true`).
3. `artifactor install`: os manifests gerados (`deploy/`) passam a
   derivar os nomes cluster-scoped do namespace de instalação
   (substituição `artifactor-artifactor` → `<namespace>-artifactor`), então
   dois installs em namespaces diferentes também não colidem.
4. Docs: README do chart (seções RBAC/Upgrading — a renomeação troca os
   objetos no upgrade; o Helm remove os nomes antigos e cria os novos),
   CHANGELOG e AGENTS.md.
5. Upgrade do chart: os labels de ownership (`meta.helm.sh/*`) fazem o Helm
   deletar os objetos antigos e criar os novos; nenhuma ação manual.

## Critérios de aceite

- `helm template` do mesmo release em `team-a` e `team-b`: ClusterRole/
  ClusterRoleBinding de nomes `team-a-artifactor`/`team-b-artifactor`
  (sem colisão); recursos namespaced seguem `artifactor`.
- `--set rbac.create=false` não renderiza nenhum Kind de RBAC
  (ClusterRole, ClusterRoleBinding, Role, RoleBinding, SCC).
- `--set rbac.create=false --set rbac.scope=namespaced` (lista vazia) não
  falha o render.
- `artifactor install --namespace team-a --dump` mostra `name:
  team-a-artifactor` nos objetos cluster-scoped; `install_test.go`
  atualizado.
- `make manifests` idempotente; `helm lint` passa.
