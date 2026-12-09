# Spec: workload identity configurável no chart (issue #15)

## O quê

O artifactor suporta workload identity de nuvem para registries privados
(AWS IRSA para ECR, GKE Workload Identity para `gcr.io`/`*.pkg.dev` e
Microsoft Entra Workload ID para ACR — flags `--ecr-auth`/`--gcp-auth`/
`--azure-auth`, default `true`), mas o Helm chart não expõe o que essas
identidades exigem — annotations na ServiceAccount e, no caso do AKS,
label no pod. Hoje nenhum dos três pode ser configurado pelo chart.

Adicionar os valores padrão de mercado e renderizá-los:

- `serviceAccount.annotations: {}` — annotations da ServiceAccount
  (ex.: `eks.amazonaws.com/role-arn`,
  `iam.gke.io/gcp-service-account`,
  `azure.workload.identity/client-id`);
- `podLabels: {}` — labels extras do pod template, **somados** aos
  selector labels (nunca substituindo-os — o selector é imutável);
- `podAnnotations: {}` — annotations do pod template (ex.:
  `azure.workload.identity/use: "true"`).

Documentar os três providers numa seção "Cloud registry authentication"
do README do chart, com um exemplo por provider.

## Por quê

Sem os valores, quem usa ECR/GCR/ACR privados não consegue instalar via
chart — o scanner não obtém as credenciais de workload identity e as
imagens desses registries ficam com erro de acesso.

## Requisitos

1. `chart/artifactor/values.yaml`: `serviceAccount.annotations`,
   `podLabels` e `podAnnotations` (todos `{}` por default, comentados).
2. `chart/artifactor/templates/serviceaccount.yaml`: bloco
   `annotations` condicionado a `serviceAccount.annotations`.
3. `chart/artifactor/templates/deployment.yaml`: `annotations` do pod
   template condicionado a `podAnnotations`; `podLabels` renderizado
   depois dos selector labels no metadata do pod template.
4. README do chart: seção "Cloud registry authentication" (EKS IRSA,
   GKE Workload Identity, AKS Entra Workload ID) + linhas dos três
   valores na tabela de configuração.
5. AGENTS.md: seções 2/11.

## Critérios de aceite

- `helm template --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::1:role/x`
  renderiza a annotation na ServiceAccount.
- `--set podLabels."azure\.workload\.identity/use"=true` renderiza o
  label no pod template e `spec.selector.matchLabels` permanece
  inalterado (upgrade não falha em selector imutável).
- README do chart documenta os três providers.
