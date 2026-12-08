# Plan: modo RBAC namespaced no chart (issue #4)

## Design

### `chart/artifactor/values.yaml`

```yaml
rbac:
  scope: cluster        # "cluster" | "namespaced"
  namespaces: []        # required when scope=namespaced
```

Comentários explicando o trade-off (cluster = acesso a todos os
secrets; namespaced = Role/RoleBinding por namespace + `NAMESPACE`).

### `chart/artifactor/templates/clusterrole.yaml`

- Regras `serviceaccounts`/`secrets` dentro de
  `{{- if eq .Values.rbac.scope "cluster" }}` … `{{- end }}` com
  whitespace control tal que o modo default renderiza o YAML
  byte-idêntico ao atual (as regras continuam na mesma ordem/identação).
- No comentário do topo, um par de linhas condicional (dentro de
  `if namespaced`) mencionando o `role.yaml` — também não altera a
  saída do modo cluster.

### `chart/artifactor/templates/role.yaml` (novo)

- Todo o conteúdo sob `{{- if eq .Values.rbac.scope "namespaced" }}`
  (no modo cluster o arquivo renderiza vazio).
- `required "rbac.namespaces must not be empty when rbac.scope is namespaced"
  .Values.rbac.namespaces` → falha o render com lista vazia.
- `range` sobre a lista: por namespace, um doc `Role` (`get` em
  `serviceaccounts` e `secrets`) e um doc `RoleBinding` (SA
  `artifactor.serviceAccountName` no namespace do release), separados
  por `---`. `{{ end }}` do range **sem** trim à esquerda para não
  colar o `---` do próximo doc na linha anterior.

### `chart/artifactor/templates/deployment.yaml`

- Env `NAMESPACE` (quote de `join "," .Values.rbac.namespaces`) apenas
  no modo `namespaced`, inserido junto dos demais envs.

### Docs

- `chart/artifactor/README.md`: linhas `rbac.scope`/`rbac.namespaces`
  na tabela + seção "RBAC modes" com exemplo de `--set`.
- READMEs en/es/pt: seção RBAC ganha parágrafo sobre o modo
  namespaced + nota de que `install`/`--in-cluster` mantêm o
  ClusterRole cluster-wide.
- AGENTS.md: seção 2 (chart) e 11 (concluídos).

## Riscos

- No modo namespaced, imagens em namespaces fora da lista não são
  descobertas (o `NAMESPACE` restringe o discovery) e seus pull
  secrets não são lidos — comportamento desejado.
- `required` só valida a lista no arquivo `role.yaml`; como todos os
  templates são avaliados no render, qualquer modo namespaced com
  lista vazia falha.
- Ordem dos docs no render: Role/RoleBinding por namespace aparecem
  após o ClusterRole (arquivos em ordem alfabética do Helm) — ordem
  de apply irrelevante (recursos independentes).

## Testes

- Sem mudanças em Go — `make build`/`go vet`/`make test` rodam para
  garantir que nada quebrou.
- Validação dos templates: helm não existe no sandbox; revisão manual
  do whitespace control + smoke `install --dump` (deploy/ inalterado).
  `helm template` nos três cenários (cluster default / namespaced com
  lista / namespaced vazio) e o teste em kind ficam para o ambiente
  com as ferramentas (anotados no tasks.md).
