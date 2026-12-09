# Plan: single source of truth para deploy/ e o Helm chart (issue #25)

## Design

### `chart/artifactor/values.yaml`

- `imagePullSecret.name: ""` (comentário: nome usado no Secret criado e
  na referência `imagePullSecrets` do Deployment — permite referenciar
  secret existente mesmo com `create: false`);
- `imagePullSecret.dockerconfigjsonBase64: ""` (payload já codificado;
  usado pela geração — o valor plain `dockerconfigjson` continua com
  `b64enc`);
- `installPlaceholders: false` (ganchos do `artifactor install`);
- `createNamespace: false` (render do Namespace; usuários do helm usam
  `--create-namespace`).

### Templates do chart

- `templates/deployment.yaml`: `imagePullSecrets` quando
  `imagePullSecret.create` **ou** `.name` (nome = `.name` se setado,
  senão `fullname-image-token`); seção DB_CA com três ramos: `dbCaCert`
  (mount real), `installPlaceholders` (env `DB_CA_CERT` vazio +
  marcadores `# DB_CA_MOUNT_PLACEHOLDER`/`# DB_CA_VOLUME_PLACEHOLDER`
  em coluna 0 — o trim `{{-` controla a indentação), nenhum.
- `templates/secret-imagepull.yaml`: nome via `imagePullSecret.name` ou
  `fullname-image-token`; data = `dockerconfigjsonBase64` se setado,
  senão `dockerconfigjson | b64enc`.
- `templates/prometheusrule.yaml`: bloco comentado do
  `ArtifactorNoRecentScan` renderizado quando `installPlaceholders`
  (texto atual do `deploy/prometheusrule.yaml.tmpl`).
- `templates/namespace.yaml` (novo): `{{- if .Values.createNamespace }}`
  Namespace com `name: {{ .Release.Namespace }}`.

### `scripts/generate-manifests.sh` + `make manifests`

- Bash + awk: para cada invocação de `helm template`, extrai os docs
  pelo comentário `# Source: artifactor/templates/<file>.yaml` e grava
  em `deploy/<alvo>`; para o SCC (3 docs), junta com `---`.
- Invocações (release `artifactor`, namespace `artifactor`):
  1. principais: `--set installPlaceholders=true --set
     createNamespace=true --set
     imagePullSecret.name=artifactor-docker-image-token`;
  2. dbca: `--set dbCaCert=__CA_BUNDLE__`;
  3. secret: `--set imagePullSecret.create=true --set
     imagePullSecret.name=artifactor-docker-image-token --set
     imagePullSecret.dockerconfigjsonBase64=__TOKEN_BASE64__`;
  4. servicemonitor: `--namespace __NAMESPACE__ --set
     serviceMonitor.enabled=true`;
  5. prometheusrule: `--set serviceMonitor.enabled=true --set
     prometheusRule.enabled=true --set installPlaceholders=true`;
  6. openshift: `--set openshift.enabled=true`.

### `install.go` / `Makefile` / CI

- `install.go`: **sem mudanças funcionais** — os placeholders
  (`__NAMESPACE__`/`__CA_BUNDLE__`/`__TOKEN_BASE64__`/marcadores
  `DB_CA_*`) continuam nos arquivos gerados; comentário do `go:embed`
  atualizado (arquivos gerados por `make manifests`).
- `Makefile`: `manifests:` roda o script; `bump` troca o sed em
  `deploy/deployment.yaml` por `$(MAKE) manifests` e inclui `deploy/` no
  commit; `logs` usa `-l app.kubernetes.io/name=artifactor`.
- `.github/workflows/test.yaml`: job `manifests` — checkout,
  `azure/setup-helm@v4` com `version: v3.19.4`, `make manifests`,
  `git diff --exit-code -- deploy/`.

### Docs

- `docs/adr/0006-manifests-gerados-do-chart.md` (opção 1; consequência
  dos labels e do upgrade in-place; helm pinado no CI; `make bump`
  regenera).
- AGENTS.md: seção 2 (`deploy/` gerado + script), seção 4
  (`make manifests`), seção 11 (concluídos).
- README (en) e README do chart: nota curta de que `deploy/` é gerado.

## Testes

- `make manifests` idempotente (segunda execução sem diff);
- `helm lint`; `make build`/`go vet`/`make test` (asserts do
  `install_test.go` continuam passando com os arquivos gerados);
- diff manual dos arquivos gerados vs. anteriores (revisão de labels,
  envs, SCC e regras).

## Fora de escopo

- Opções 2/3 do issue (Helm SDK embutido; chamar helm no `install`).
- `artifactor install` não ganha dependência de helm: só a regeneração
  (`make manifests`) e o CI precisam dele.
