# Plan: workload identity configurável no chart (issue #15)

## Design

### `chart/artifactor/values.yaml`

- `serviceAccount.annotations: {}` (dentro do bloco `serviceAccount`
  existente, comentário `# --`);
- `podLabels: {}` e `podAnnotations: {}` no nível raiz, logo após o
  bloco `serviceAccount`, com comentários deixando claro que
  `podLabels` é somado aos selector labels (que não podem mudar).

### `chart/artifactor/templates/serviceaccount.yaml`

- `{{- with .Values.serviceAccount.annotations }}` + `annotations:` +
  `toYaml | nindent 4`.

### `chart/artifactor/templates/deployment.yaml`

- No metadata do pod template: `{{- with .Values.podAnnotations }}`
  antes de `labels`; no bloco `labels`, os selector labels do helper +
  `{{- with .Values.podLabels }}{{- toYaml . | nindent 8 }}`. Os
  selector labels do `spec.selector` não mudam.

### `chart/artifactor/README.md`

- Linhas novas na tabela de configuração
  (`serviceAccount.annotations`, `podLabels`, `podAnnotations`);
- Seção "Cloud registry authentication" com exemplo por provider:
  - **AWS EKS (IRSA)**: `--set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::<account>:role/<name>`
    (+ nota de `--ecr-auth`, default on);
  - **GKE Workload Identity**: `--set serviceAccount.annotations."iam\.gke\.io/gcp-service-account"=<gcp-sa>@<project>.iam.gserviceaccount.com`;
  - **AKS Entra Workload ID**: `--set serviceAccount.annotations."azure\.workload\.identity/client-id"=<client-id> --set podLabels."azure\.workload\.identity/use"=true`
    (+ envs `AZURE_TENANT_ID`/`AZURE_CLIENT_ID`/`AZURE_FEDERATED_TOKEN_FILE` no
    deployment do usuário via podAnnotations/env extra — o pod do
    chart não injeta esses envs; documentar que o artifactor lê os
    `AZURE_*`).
- AGENTS.md: nota curta na seção 2 (chart) e item na lista de
  concluídos (seção 11).

### Fora de escopo

- `artifactor install --service-account-annotation` (paridade do CLI) —
  o issue marca como follow-up opcional.

## Riscos

- `podLabels` com chave colidindo com os selector labels
  (`app.kubernetes.io/name`/`instance`) renderizaria label duplicado e
  quebraria o selector imutável no upgrade — documentado no comentário
  do valor (sem validação hard por ora).

## Testes

- `helm template` (defaults, annotation IRSA, podLabels Entra,
  podAnnotations) — `helm` baixado no sandbox para validação real;
  asserts de que `spec.selector.matchLabels` não muda e que os campos
  renderizam nos objetos certos.
- `make build`/`go vet`/`make test` seguem verdes (sem código Go).
