# Spec: modo RBAC namespaced no chart (issue #4)

## O quê

1. O Helm chart ganha o valor **`rbac.scope`**:
   - `cluster` (default) — comportamento atual: o ClusterRole concede
     `get` em `serviceaccounts` e `secrets` em **todos os namespaces**;
   - `namespaced` — o ClusterRole mantém **apenas** `pods` e
     `replicasets` (cluster-wide); para cada namespace em
     **`rbac.namespaces`** o chart renderiza um `Role` + `RoleBinding`
     com `get` em `secrets` e `serviceaccounts` **apenas naquele
     namespace**. O deployment recebe `NAMESPACE=<mesma lista>`, então
     o discovery só lê os namespaces concedidos.
2. Renderizar com `rbac.scope=namespaced` e `rbac.namespaces` vazio
   **falha** (erro claro de template).
3. Docs: seção RBAC dos READMEs (en/es/pt) e do README do chart
   explicam os dois modos e o trade-off.

## Por quê

O ClusterRole atual permite ler **todos os Secrets do cluster** (o
scanner só precisa dos `imagePullSecrets` referenciados pelos pods e
seus ServiceAccounts). Se o pod do artifactor for comprometido, todas
as credenciais do cluster ficam expostas — motivo comum de rejeição em
reviews de segurança. O discovery já busca SAs/Secrets **por nome
dentro do namespace de cada pod** (`internal/k8s/k8s.go`
`payloadsForPod`/`secretPayload`), então a permissão pode ser escopada
por namespace sem mudança de código.

## Requisitos

1. `values.yaml`: `rbac.scope: cluster` + `rbac.namespaces: []` (com
   comentários).
2. `templates/clusterrole.yaml`: regras de `serviceaccounts`/`secrets`
   condicionadas a `rbac.scope=cluster`; com o default, a saída do
   `helm template` é **idêntica** à atual.
3. `templates/role.yaml` (novo): em `namespaced`, para cada ns em
   `rbac.namespaces`: `Role` (`get` em `serviceaccounts`/`secrets`) +
   `RoleBinding` (para a SA do release, namespace do release); lista
   vazia → `required` falha o render.
4. `templates/deployment.yaml`: env `NAMESPACE =
   join(",", rbac.namespaces)` quando `namespaced` (ausente em
   `cluster`).
5. Sem mudanças no `deploy/` nem no `install`/`--in-cluster` (mantêm o
   ClusterRole cluster-wide; documentado nos READMEs).

## Critérios de aceite

- `rbac.scope=cluster` (default): `helm template` igual ao atual.
- `rbac.scope=namespaced` + `rbac.namespaces={a,b}`: Role/RoleBinding
  em `a` e `b`, ClusterRole sem a regra de `secrets`, env
  `NAMESPACE=a,b`.
- `rbac.scope=namespaced` + lista vazia: render falha.
- Em kind: pod no ns `a` com imagem privada + pull secret escaneia;
  `kubectl auth can-i get secrets -n kube-system
  --as=system:serviceaccount:artifactor:artifactor` → `no`.
- Seção RBAC dos três READMEs explica os dois modos e o trade-off.
