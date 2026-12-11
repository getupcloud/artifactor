# Spec: recursos afetados por CVEs (botão + endpoint)

## O quê

1. Um botão **"Affected Resources"** no SPA (barra de filtros da tabela de
   CVEs) abre um diálogo com a lista de **recursos de workload afetados**
   pelas CVEs atualmente filtradas: `deployment`, `statefulset`,
   `daemonset`, `replicaset`, `job` e `cronjob` (kinds fixos; pods soltos
   ficam de fora). Cada objeto aparece com `namespace`, `kind/name` e a
   **lista de CVEs que o afetam** (CVE-ID + severidade).
2. **Deduplicação**: um ReplicaSet controlado por um Deployment não aparece
   — só o Deployment aparece (o mesmo para Job controlado por CronJob). A
   resolução da cadeia de owners acontece na descoberta (o discovery já
   caminha RS → Deployment; passa a caminhar também Job → CronJob).
3. **Endpoint** `GET /api/affected-resources` para consulta por ferramenta
   externa, aceitando os mesmos filtros de `/api/cves`. A **URL completa**
   do endpoint (com os filtros atuais) aparece **no topo do diálogo**.

## Por quê

A tabela de CVEs responde "quais CVEs existem e em quais imagens"; falta a
pergunta inversa, essencial para triagem e remediação: "quais workloads
estão afetados e por quais CVEs". Hoje quem quer isso precisa cruzar
manualmente o CSV/API (colunas Image/Namespace/Controller) — e um ReplicaSet
de um Deployment aparece como linha separada. Um endpoint dedicado também
permite que ferramentas externas (ticketing, notificação) consumam a lista
sem parsear o CSV.

## Requisitos

1. **Descoberta** (`internal/k8s`): `Discover` passa a listar `batch/v1`
   Jobs e a resolver a cadeia Job → CronJob no `controllerFor` (o pod de um
   Job de um CronJob vira `cronjob/<nome>`; Job solto continua `job/<nome>`),
   espelhando o que já existe para RS → Deployment. RBAC do chart
   (ClusterRole, ambos os scopes) ganha `jobs` get/list no grupo `batch`;
   `deploy/` regenerado via `make manifests` (vale também para o pod
   `--in-cluster`, que embute `deploy/`).
2. **API**: `GET /api/affected-resources` com os mesmos filtros de
   `/api/cves` (`image`, `artifact`, `severity`, `exclude`, `id`, `fixed`,
   `namespace`, `exclude-vex`, `kev`, `epssMin`); responde
   `{"url": "<path>?<query>", "objects": [...]}` onde cada objeto é
   `{namespace, kind, name, cves: [{id, severity}]}`. Agregação a partir
   dos resultados escaneados: para cada CVE filtrada, os
   `namespace/controller` das imagens que a contêm viram objetos; CVEs
   deduplicadas por ID (maior severidade vence) e ordenadas por severidade
   desc + ID; objetos ordenados por namespace, prioridade de kind
   (deployment, statefulset, daemonset, replicaset, job, cronjob) e nome.
   Kinds fora da lista (ex. `pod/`) e controllers malformados são
   ignorados. Cada CVE inclui **por padrão** `cvss`,
   `epss`/`epssPercentile` e `severitySource` (da linha de maior
   severidade quando deduplicada); **`detail=0`** deixa a resposta
   enxuta. A UI pede `detail=0` por padrão e tem um **checkbox** no
   diálogo para ligar os detalhes.
3. **SPA**: botão "Affected Resources" na barra de filtros (à direita);
   diálogo com a URL completa do endpoint no topo (só no modo live — o
   snapshot exportado não tem backend), um **checkbox** "Show CVE details
   (CVSS, EPSS, severity source)" e a lista de objetos, cada um expansível.
   A UI busca sem detalhes por padrão (`detail=0`); com o checkbox ligado,
   busca os detalhes e as CVEs são exibidas numa **tabela** com títulos
   (colunas Severity, CVE, CVSS — maior score —, EPSS e Severity Source;
   células vazias mostram "—" quando os detalhes estão desligados).
   Sem objetos (ou `--from-sbom`, sem workloads) mostra "No affected
   resources".
4. **Snapshot/histórico**: o botão funciona offline — o snapshot exportado
   e a view de histórico calculam os objetos client-side a partir dos dados
   embutidos (mesmo shape do endpoint; sem URL, pois não há backend).
5. **Docs**: AGENTS.md (seção 2: endpoint novo e a cadeia Job → CronJob na
   descoberta; seção 11) e CHANGELOG `[Unreleased]`. Sem flag nova, sem
   mudança nos READMEs de flags.

## Critérios de aceite

- Cluster com Deployment `web/nginx` (via RS) + Job `batch/migrate` de um
  CronJob `batch/migrate`: o diálogo lista `deployment/nginx` e
  `cronjob/migrate` — nenhum `replicaset/*` do nginx nem `job/migrate`
  aparecem.
- Cada objeto lista os IDs das CVEs das imagens que ele roda, deduplicados
  e ordenados; filtros da tabela (imagem, severidade, fix, VEX, KEV,
  EPSS, artifact, namespace) valem no endpoint e no diálogo — com
  `image=X`, só os workloads que rodam X aparecem (e as CVEs usam os
  matches da própria imagem).
- `curl <url do topo do diálogo>` retorna o mesmo JSON exibido.
- Snapshot exportado: o botão abre o diálogo com os mesmos objetos
  (client-side), sem a linha da URL.
- `--from-sbom` (sem workloads): endpoint responde `{"url":..., "objects":[]}`.
- `helm template`/`artifactor install --dump` mostram `jobs` no
  ClusterRole; `make manifests` idempotente; `make vet`, `go vet -tags
  integration ./...` e `make test` verdes.
