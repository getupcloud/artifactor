# Spec: single source of truth para deploy/ e o Helm chart (issue #25)

## O quê

Os mesmos recursos Kubernetes são definidos duas vezes: em `deploy/*.yaml`
(embutidos no binário e aplicados por `artifactor install` e
`--in-cluster`) e em `chart/artifactor/templates/`. Toda mudança em um
lado precisa ser copiada à mão no outro, e eles já divergem (comentários,
labels, `SCAN_INTERVAL`).

Adotar a **opção 1 (Generate)** do issue:

1. `make manifests` roda `helm template` com valores fixos e regenera
   `deploy/` a partir do chart (o chart vira a única fonte de verdade);
   `install.go` continua embutindo os arquivos de `deploy/` via
   `go:embed`.
2. CI falha quando o output gerado está desatualizado
   (`git diff --exit-code -- deploy/` após `make manifests`).
3. ADR em `docs/adr/` documenta a decisão; AGENTS.md seção 2 atualizado.

## Por quê

Duplicação manual de manifests é fonte contínua de drift — cada fix de
chart precisa de um espelho em `deploy/` (ou vice-versa), e os defaults
já divergem silenciosamente. Gerar um lado do outro elimina a classe
inteira de bugs.

## Requisitos

1. **Knobs de geração no chart** (defaults não mudam o comportamento do
   chart para quem usa `helm install`):
   - `imagePullSecret.name` (referência no Deployment mesmo com
     `create: false`; nome do Secret quando criado) e
     `imagePullSecret.dockerconfigjsonBase64` (payload já em base64);
   - `installPlaceholders` — renderiza os ganchos usados pelo
     `artifactor install`: env `DB_CA_CERT` vazio + comentários
     `# DB_CA_MOUNT_PLACEHOLDER`/`# DB_CA_VOLUME_PLACEHOLDER` no
     deployment e o bloco comentado do `ArtifactorNoRecentScan` na
     PrometheusRule;
   - `createNamespace` + template `namespace.yaml`.
2. `scripts/generate-manifests.sh` (extract por `# Source:` com awk) +
   target `make manifests`; executa os renders:
   - principais (namespace, serviceaccount, clusterrole,
     clusterrolebinding, deployment, service) com
     `installPlaceholders=true`, `createNamespace=true`,
     `imagePullSecret.name=artifactor-docker-image-token`;
   - `dbca.yaml.tmpl` com `dbCaCert=__CA_BUNDLE__`;
   - `imagepullsecret.yaml.tmpl` com `create=true`,
     `dockerconfigjsonBase64=__TOKEN_BASE64__`,
     `name=artifactor-docker-image-token`;
   - `servicemonitor.yaml.tmpl` com `--namespace __NAMESPACE__` +
     `serviceMonitor.enabled=true`;
   - `prometheusrule.yaml.tmpl` com serviceMonitor+prometheusRule
     enabled + `installPlaceholders=true`;
   - `openshift.yaml.tmpl` com `openshift.enabled=true` (3 docs).
3. `Makefile`: target `manifests`; `bump` passa a regenerar via
   `make manifests` (em vez de sed em `deploy/deployment.yaml`) e
   commita `deploy/`; `logs` usa o label do chart
   (`app.kubernetes.io/name=artifactor`).
4. CI (`.github/workflows/test.yaml`): job que instala helm (pinned),
   roda `make manifests` e falha com `git diff --exit-code -- deploy/`.
5. `install.go`/testes: mecânica de placeholders preservada (os
   `.yaml.tmpl` gerados continuam carregando `__NAMESPACE__`,
   `__CA_BUNDLE__`, `__TOKEN_BASE64__` e os marcadores `DB_CA_*`);
   asserts do `install_test.go` seguem válidos.

## Critérios de aceite

- Cada recurso tem um único lugar de definição: `deploy/` é gerado do
  chart e o `git diff` após `make manifests` fica vazio (idempotente).
- CI falha quando o output gerado está desatualizado.
- `artifactor install --dump` (defaults) equivale ao `helm template`
  com os valores correspondentes — garantido pelo gate de CI; os testes
  Go continuam validando o render do `install` (ordem, placeholders,
  flags).
- ADR em `docs/adr/` + AGENTS.md seção 2 atualizados.

## Riscos

- **Labels mudam no caminho do `install`**: os manifests passam a ter os
  labels do chart (`app.kubernetes.io/*` + `helm.sh/chart`) em vez de
  `app: artifactor` — o selector do Deployment (imutável) muda, então
  uma instalação existente não faz upgrade in-place; precisa
  uninstall/install. Documentado no ADR.
- O render do `helm template` varia entre versões do helm — a versão é
  pinada no CI.
