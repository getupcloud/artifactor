# ADR-0006: deploy/ gerado do Helm chart (single source of truth)

- Data: 2026-12-09
- Status: Aceito

## Contexto

Os mesmos recursos Kubernetes são definidos duas vezes: `deploy/*.yaml`
(embutidos no binário e aplicados por `artifactor install`/`--in-cluster`)
e `chart/artifactor/templates/`. Toda mudança precisa ser copiada à mão
entre os dois lados, e o drift já era visível (labels, comentários,
defaults). O issue #25 propôs três opções.

## Decisão

**Opção 1 — Generate**: o Helm chart é a única fonte de verdade, e
`deploy/` é **gerado** dele:

- `make manifests` roda `scripts/generate-manifests.sh`, que executa
  `helm template` com valores fixos e extrai os documentos para
  `deploy/*.yaml` e `deploy/*.yaml.tmpl`;
- `install.go` continua embutindo `deploy/` via `go:embed` (nenhuma
  dependência de helm em runtime);
- knobs de geração no chart (`installPlaceholders`, `createNamespace`,
  `imagePullSecret.name`/`dockerconfigjsonBase64`) não alteram o
  comportamento padrão do `helm install`;
- CI falha quando `git diff --exit-code -- deploy/` não está vazio após
  `make manifests` (helm pinado em v3.19.4 no job);
- `make bump` regenera os manifests em vez de editar
  `deploy/deployment.yaml` via sed.

As opções 2 (Helm SDK embutido) e 3 (`install` chamar helm) foram
rejeitadas por adicionarem dependência grande em runtime ou binário
externo.

## Consequências

- Uma definição por recurso; `deploy/` deixa de ser editado à mão.
- Os manifests do caminho `install` passam a carregar os labels do chart
  (`app.kubernetes.io/*` + `helm.sh/chart`) em vez de `app: artifactor`.
  Como o selector do Deployment é imutável, uma instalação existente via
  `artifactor install` **não faz upgrade in-place** — requer
  uninstall/install uma vez. O `make logs` usa o novo label.
- Regenerar `deploy/` exige helm (só desenvolvimento/CI, não os
  usuários).
- O render do `helm template` pode variar entre versões do helm; a
  versão usada no CI fica pinada.
