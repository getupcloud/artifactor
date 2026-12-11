# Plan: recursos afetados por CVEs

## Decisões

- **Dedup na descoberta, não no report**: a cadeia de owners é resolvida
  uma vez em `internal/k8s` (onde a informação existe) e o report só agrega
  `namespace + controller`. O discovery já caminha RS → Deployment via
  `replicaSetOwners`; adicionamos `jobOwners` (list de `batch/v1` Jobs —
  o ownerRef do Job já aponta para o CronJob, não é preciso listar
  CronJobs) e `controllerFor` passa a consultar os dois mapas. Sem
  heurísticas de nome no API.
- **Endpoint reusa `filteredCVEs`**: os mesmos filtros de `/api/cves`
  (mesma semântica, mesmos erros 400) e as linhas `cveOut` já carregam
  `Images []imageRef{Image, Namespace, Controller}` — a agregação é um
  passo puro sobre o resultado filtrado.
- **Shape do payload**: `{"url", "objects":[{namespace, kind, name,
  cves:[{id, severity}]}]}` — `url` é o path+query do request (para o
  payload ser auto-descritivo); o SPA prefixa `location.origin` na linha do
  diálogo.
- **Snapshot/histórico client-side**: `snapshotAPI` ganha o case
  `/api/affected-resources` (mesma função de agregação usada pelo modo
  live-offline); `/api/affected-resources` entra em `historyDataPaths`.
- **Kinds fixos** (ordem de exibição): deployment, statefulset,
  daemonset, replicaset, job, cronjob. `pod/` e controllers sem `/` são
  ignorados.

## Mudanças

1. `internal/k8s/k8s.go`:
   - `jobOwners(ctx, namespaces) (map[string]string, error)` — lista Jobs
     (cluster-wide, filtrados por namespace como o `replicaSetOwners`) e
     mapeia `ns/nome` → `job/nome`, ou `cronjob/nome` quando o ownerRef
     controlador é um CronJob;
   - `Discover` chama `jobOwners` (erro → `list jobs: %w`);
   - `controllerFor(pod, rsOwners, jobOwners)` consulta `jobOwners` para
     pods cujo controlador é um Job.
2. `internal/api/server.go`:
   - structs `affectedCVE{ID, Severity}` / `affectedObject{Namespace,
     Kind, Name, Cves}`;
   - `affectedResources(q url.Values) ([]affectedObject, error)` — roda
     `filteredCVEs(q)`, agrega por `namespace+controller` (split do
     controller em `kind/name`), dedup de CVEs por ID (severidade máxima),
     ordena (objetos: namespace, prioridade de kind, nome; CVEs:
     severidade desc, ID);
   - `handleAffectedResources` — `GET /api/affected-resources`, payload com
     `url` (path + query do request) e `objects`;
   - rota no `Handler()`.
3. `chart/artifactor/templates/clusterrole.yaml`: regra `batch`/`jobs`
   list+get (fora do bloco `scope=cluster`, junto do `replicasets`) +
   comentário; `make manifests` regenera `deploy/`.
4. `web/index.html`:
   - botão `#affected-btn` "Affected Resources" na barra de filtros
     (`margin-left: auto`);
   - modal `#affected-modal` (wide): linha da URL (mono, só live), lista
     `#aff-list` de objetos expansíveis, hint vazio, Close;
   - `affectedParams()` = `buildCVEsParams()` (sem sort/page);
   - `openAffected()` — live: `fetch /api/affected-resources`; snapshot/
     histórico: agregação client-side via `snapshotAPI`;
   - `snapshotAPI` case `/api/affected-resources` +
     `historyDataPaths.add("/api/affected-resources")`;
   - `renderAffected(objects)` — cabeçalho `kind/name` + namespace + N
     CVEs, expansão com chips (badge severidade + ID mono).
5. Testes:
   - `internal/k8s/k8s_test.go`: `controllerFor` com Job → CronJob e Job
     solto; `Discover` com Jobs (instances resolvidas);
   - `internal/api/server_test.go`: endpoint — agregação, dedup por CVE,
     dedup de objetos, filtros (severity/exclude-vex/namespace), kinds
     ignorados, `--from-sbom` (sem instances) e ordenação.
6. Docs: AGENTS.md seções 2/11; CHANGELOG.md `[Unreleased]`.

## Riscos

- **RBAC novo** (`jobs` list): aditivo no ClusterRole; quem usa
  `rbac.create=false` ou pré-provisiona RBAC precisa adicionar a regra —
  sem ela, a descoberta falha? Não: erro de listar jobs aborta o
  discovery. Mitigação: manter a tolerância atual? O `replicaSetOwners`
  já é fail-fast (`list replicasets: %w`), então `jobs` segue o mesmo
  padrão e a doc do chart cobre a regra nova (README do chart, seção
  RBAC). **Decisão**: fail-fast como replicasets (mesma classe de erro,
  comportamento previsível).
- **Mudança de exibição**: pods de Jobs de CronJobs passam a mostrar
  `cronjob/...` no Controller (CSV, expansões, métricas `kind/object`) —
  mudança pretendida (o objeto real afetado é o CronJob).
- **Custo da agregação**: O(linhas filtradas × refs) por request —
  comparável ao `/api/cves` existente; sem cache (os dados são em
  memória).
