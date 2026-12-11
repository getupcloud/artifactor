# AGENTS.md — artifactor

> Contexto e convenções do projeto para agentes de IA (DeepSeek Coder,
> Claude Code, Cursor, Codex...). Carregue este arquivo no início de toda
> sessão de desenvolvimento. Responda ao usuário em **português**.
> Decisões de arquitetura detalhadas: `docs/adr/`. Specs de features:
> `specs/###-titulo/{spec,plan,tasks}.md` (Spec Kit).

## 1. Visão geral

- **artifactor** — app web (Pod + Service no Kubernetes) que escaneia **todas
  as imagens de contêiner rodando no cluster** em busca de CVEs, usando
  **syft** e **grype como bibliotecas Go embutidas** (nenhum binário externo)
  e o **client-go** oficial (in-cluster via `kubernetes.default.svc`, fallback
  kubeconfig para dev local).
- Módulo `github.com/getupcloud/artifactor`; o diretório local do repo é
  `/workspace` (nome diferente do módulo).
- Remote: `git@github.com:getupcloud/artifactor.git`.
- Resultados exibidos numa SPA filtrável (severidade, artefato/pacote, CVE id)
  e exportados como relatórios auto-contidos (HTML/CSV/SBOM/grype).

## 2. Mapa do repositório

- `main.go` — CLI: `scan` (padrão), `install`, `uninstall` e o subcomando
  oculto `cat`; flags; orquestração dos exports.
- `install.go` — renderização dos manifests (embed de `deploy/*.yaml` e
  templates `.tmpl`), apply/delete via kubectl.
- `in_cluster.go` — feature `scan --in-cluster` (criação do pod, polling de
  logs, download do relatório, prompts).
- `internal/scanner/` — pipeline: discovery → syft/grype → store;
  `grypedb.go` (curator/provider do DB), `grypedbdirect.go` (download
  direto), `scanstats.go` (stats incl. taxas de erro por registry),
  `grypelog.go` (roteia logs do grype pelo logx). Módulos principais Go
  com pseudo-versão (`v0.0.0-…`) ou `(devel)` são pulados em silêncio
  pelo matcher golang — ficam expostos como `unevaluatedPackages` em
  `/api/images` e no SPA; `--go-main-module-pseudo-versions` liga a
  comparação (falsos positivos).
- `internal/selfupdate/` — check do último release do GitHub no início do
  scan e substituição do binário local (download do asset tar.gz, extração
  do binário, rename atômico, fallback `sudo install`).
- `internal/k8s/` — wrapper do client (discovery, pull secrets, cadeia de
  owners), `podops.go` (apply/delete de objetos, helpers de pod, exec);
  `NewFromKubeconfig`/`KubeconfigContexts` (clients a partir de conteúdo de
  kubeconfig). O `Discover` resolve a cadeia de owners dos pods
  (ReplicaSet → Deployment e Job → CronJob, listando replicasets e jobs),
  então as instances carregam o workload de topo
  (`deployment/x`, `cronjob/x`…).
- `internal/clusters/` — registro de clusters em memória para o SPA
  (cluster do startup + kubeconfigs colados na UI; o conteúdo dos
  kubeconfigs nunca sai do processo) + a seleção de **namespaces**
  (`SelectNamespaces`/`SelectedNamespaces`/`ScanNamespaces` — o
  conjunto selecionado limita o próximo scan; vazio = lista do
  `--namespace`; reset ao trocar cluster/context).
- `internal/api/` — servidor HTTP, endpoints JSON, exports HTML/CSV/SBOM;
  endpoints `/api/clusters` (list/add/remove/select/context/namespaces —
  `GET /api/clusters/namespaces` lista os namespaces do cluster
  selecionado intersectados com `--namespace` e `POST
  /api/clusters/namespace` seleciona o conjunto que limita o scan,
  limpando os resultados; o ClusterRole do chart ganhou
  `namespaces` get/list no scope cluster),
  `/api/cves-page` (tabela de CVEs paginada: mesmos filtros de
  `/api/cves` + `page`/`pageSize`/`sort`/`dir`, clamp na última página,
  `{rows,total,page,pageSize}`; sort em cve/severity/package/version/
  image/matcher/epss com tie-break na ordem default; filtros `kev=1`
  (só CVEs do catálogo KEV da CISA) e `epssMin=0..1` valem também no
  CSV),
  `/api/scan/cancel` (cancela o scan em andamento; imagens "scanning"
  voltam a "queued"), `/api/affected-resources` (objetos de workload
  afetados pelas CVEs filtradas — mesmos filtros de `/api/cves`;
  `{url, objects:[{namespace,kind,name,cves:[{id,severity}]}]}`; kinds
  deployment/statefulset/daemonset/replicaset/job/cronjob, sem pods;
  dedup por ID de CVE com maior severidade; a dedup RS→Deploy e
  Job→CronJob vem da descoberta; o filtro `image` restringe aos
  workloads que rodam essa imagem; cada CVE inclui `cvss`/`epss`/
  `epssPercentile`/`severitySource` **por padrão** — `detail=0` deixa a
  resposta enxuta; a UI pede `detail=0` e um checkbox no diálogo liga os
  detalhes, exibidos numa tabela por CVE (colunas Severity/CVE/CVSS/
  EPSS/Severity Source com títulos),
  inclusive offline), `/api/db/update` (força um update do banco em
  background, ignorando o TTL de 2h; 409 com update em andamento) e
  `/api/vex` (a list inclui os docs `--vex` do
  startup + uploads; add/remove/download de uploads e download dos docs do
  startup — os do startup não são removíveis pela UI; add/remove
  reprocessa as CVEs sem rescan). Cada CVE expõe `cvss` (vetores
  `{source,version,vector,baseScore}` do registro casado, com fallback
  para o registro NVD relacionado) e `severitySource`
  (`{namespace,fromCvss}` — de onde a severidade veio; severidade de
  vendor vence, senão deriva do score CVSS; matches normalizados pelo
  grype para a CVE do NVD e o scheme `SeveritySchemeCVSS` do handle v6
  são a ground truth); sem labels novos de métricas (issue #41).
- `internal/vex/` — registro em memória dos documentos VEX enviados pela UI
  (temp file por doc para o processador do grype ler, resumo OpenVEX/CSAF).
- `internal/metrics/` — endpoint Prometheus `GET /metrics` em listen separado
  (client oficial `prometheus/client_golang`: Go/process collectors +
  registry; as séries derivadas do Store são emitidas por um
  `prometheus.Collector` customizado a cada scrape): `artifactor_image_status`,
  `artifactor_image_vulnerabilities` e `artifactor_image_cve`, uma série
  por **instância de workload** (labels
  image/tag/status ou severity/fixed/kev ou cve/severity +
  namespace/kind/object do workload — `kind/nome` vem do `Controller` da
  descoberta; imagens sem workload ficam com os três vazios). O gauge
  `artifactor_image_vulnerabilities{severity,fixed,kev}` conta **CVEs
  distintas por severidade, fixabilidade e KEV** (`fixed="true"` = pelo
  menos um match da CVE tem `FixedIn`; `kev="true"` = pelo menos um match
  está no catálogo KEV da CISA; maior severidade vence; VEX excluído) —
  cardinalidade baixa, é o que dashboards/alertas usam. As séries
  por-CVE (`artifactor_image_cve` e `artifactor_image_cve_vex_suppressed`)
  são opcionais via `--metrics-cve-detail`/`METRICS_CVE_DETAIL` (default
  `true` no CLI, `false` no deployment/chart). O
  horário do scan **não** é label (recriava todas as séries a cada
  rescan e re-disparava os alertas): vive no gauge
  `artifactor_image_last_scan_timestamp_seconds{image,tag}` (Unix
  seconds, uma série por imagem escaneada; omitido quando nunca
  escaneada). CVEs suprimidas por VEX (`VexStatus` não-vazio) **não**
  entram em `artifactor_image_cve` nem na contagem (não disparam os
  alertas); aparecem
  no gauge `artifactor_image_cve_vex_suppressed{image,tag,cve,vex_status}`
  (as partições são deduplicadas separadamente — CVE com matches
  suprimidos e não suprimidos conta nos dois). As CVEs são deduplicadas
  por imagem (uma série por CVE, não por pacote; quando os matches
  discordam, vale a maior criticidade), senão o Prometheus rejeitaria
  séries duplicadas. **Self-health** (issue #10): o Store é dono dos
  instrumentos de ciclo de vida — `artifactor_scan_runs_total{result}`
  (success/error/canceled via `FinishScan(scanner.ScanResult(err))`),
  `artifactor_scan_duration_seconds` (histograma 30s–1h),
  `artifactor_image_scan_errors_total{registry}` (acumulado no
  `SetStats`) e `artifactor_grype_db_update_failures_total`
  (`IncDBUpdateFailures`, chamado nos erros de init/refresh do banco) —
  registrados pelo handler (`Store.MetricsCollectors()`); o collector
  também emite `artifactor_build_info{version,goversion}` e, por scrape,
  `artifactor_scan_in_progress` (de `IsScanning`),
  `artifactor_last_successful_scan_timestamp_seconds`,
  `artifactor_registry_scan_error_ratio{registry}` (do último
  `Stats`) e `artifactor_grype_db_built_timestamp_seconds` (setado pelo
  main com o `status.Built` do init/refresh do banco). Meta-alertas
  associadas: `ArtifactorNoRecentScan` (só no chart, com
  `scanInterval > 0`; 2× o intervalo), `ArtifactorGrypeDBStale`
  (`prometheusRule.dbStaleAfter`, default 259200s), `ArtifactorRegistryErrors`
  (`prometheusRule.registryErrorRatio`, default 0.2) e `ArtifactorDown`
  (`up{job=~"serviceMonitor/<ns>/<fullname>/.+"}`; no tmpl do `install`
  o NoRecentScan fica comentado — o `install` não configura
  `SCAN_INTERVAL`).
- `internal/registryauth/` — parsing de docker config, extração de authority.
- `internal/ecr/` — cadeia de credenciais AWS (IRSA) para ECR.
- `internal/gcp/` — token do metadata server do GKE (Workload Identity) para
  registries Google (gcr.io/\*.pkg.dev).
- `internal/azure/` — client assertion flow do Entra ID (AKS Workload
  Identity, envs `AZURE_*`) para ACR (\*.azurecr.io).
- `internal/logx/` — logger nivelado; toda linha carrega `arquivo:linha` do
  chamador (path relativo ao repo).
- `web/index.html` — SPA (go:embed); `web/names.json` — lista de
  vulnerabilidades nomeadas (fallback embutido, refresh do GitHub). A
  SPA embute a versão do binário (placeholder `__ARTIFACTOR_VERSION__`
  substituído por `main.go` ao servir) e faz **full reload** (uma vez
  por sessão de tab) quando a versão do `/api/status` difere — upgrade
  do backend entrega a interface nova sem refresh manual.
- `deploy/` — namespace/SA/RBAC/deployment/service + templates
  (`dbca.yaml.tmpl`, `openshift.yaml.tmpl`, `imagepullsecret.yaml.tmpl`,
  `servicemonitor.yaml.tmpl`, `prometheusrule.yaml.tmpl`). **Gerado** do
  chart (fonte única de verdade, ADR-0006) por `make manifests`
  (`scripts/generate-manifests.sh`, helm): não editar à mão — o CI falha
  com output desatualizado. Os labels do caminho `install` são os do
  chart (`app.kubernetes.io/*`); o selector do Deployment é imutável,
  então uma instalação existente não faz upgrade in-place.
- `chart/artifactor/` — Helm chart com os mesmos recursos do `install`
  (SA/ClusterRole/ClusterRoleBinding/Deployment/Service + ServiceMonitor,
  PrometheusRule, SCC do OpenShift, ConfigMap do CA do banco e
  imagePullSecret opcionais; valores em `values.yaml`, helpers
  `_helpers.tpl`, nomes via `fullnameOverride`/`nameOverride`; `appVersion`
  acompanha o `VERSION` do Makefile). Exposição da UI:
  `service.annotations`/`port`/`metricsPort` e Ingress (`ingress.*`,
  networking.k8s.io/v1) ou HTTPRoute (`httpRoute.*`, Gateway API)
  opcionais apontando para a porta `http` — **a UI/API não têm
  autenticação embutida** (scans, upload VEX e cadastro de clusters por
  kubeconfig ficam abertos), então o README/NOTES mandam colocar atrás
  de proxy autenticador (ex. oauth2-proxy, issue #26). Pull secret da imagem: valor
  `imagePullSecrets` (lista de `{name}` de Secrets **já existentes** no
  namespace — recomendado, sem credenciais nos values) e/ou
  `imagePullSecret.*` (o chart cria o Secret do `dockerconfigjson`, em
  texto puro no release); o Deployment referencia a união deduplicada
  (helper `artifactor.imagePullSecretNames`). Pod roda com root filesystem
  read-only + `runAsGroup` 65532; o espaço gravável são os emptyDirs
  `/data` (DB + histórico, `sizeLimit` 8Gi — `persistence.data.sizeLimit`)
  e `/tmp` (`TMPDIR=/tmp`, `sizeLimit` 4Gi — `persistence.tmp.sizeLimit`;
  as camadas de imagem e temp files do syft/grype e dos uploads VEX vão
  para `/tmp`); o container declara `ephemeral-storage` request 4Gi /
  limit 12Gi para o scheduler contabilizar os emptyDirs. Persistência do
  histórico: `persistence.enabled` (default `false`) cria um PVC (ou usa
  `persistence.existingClaim`) montado **só** em `historyDir` — o
  histórico sobrevive à troca do pod; `storageClass`/`size`/
  `accessModes` configuram o PVC e o Deployment muda para
  `strategy.type: Recreate` (RWO não monta em dois pods no rolling
  update; issue #3). Cache/mirror do banco: `persistence.db.enabled`
  monta `/data/db` num PVC (`<fullname>-db` ou `persistence.db.existingClaim`)
  para o restart reusar o banco em vez de re-baixar ~3,5 GiB, e `dbUrl`
  (env `DB_URL` = `--db-url`) aponta para um mirror interno da
  distribuição (`latest.json` + archive) em clusters air-gapped
  (issue #32). `stateDir` (env `STATE_DIR`, default `/data/state`) salva
  e restaura os resultados entre restarts (o PVC do histórico é montado
  lá com `persistence.enabled`) e `leaderElection` (env
  `LEADER_ELECTION=true`) elege o líder de scan via Lease
  (`leases` get/create/update no ClusterRole; issue #31). RBAC:
  `rbac.create=false` não renderiza nenhum objeto de RBAC (pré-
  provisionado externamente); `rbac.scope=cluster` (default,
  ClusterRole cluster-wide com serviceaccounts/secrets em todos os
  namespaces) ou `namespaced` (ClusterRole só com pods/replicasets/jobs +
  `Role`/`RoleBinding` por namespace de `rbac.namespaces` com get em
  serviceaccounts/secrets, env `NAMESPACE=<lista>`; lista vazia falha
  o render — template `role.yaml`). Os objetos **cluster-scoped**
  (ClusterRole/ClusterRoleBinding/SCC) usam o helper
  `artifactor.clusterScopedName` = `<namespace>-<fullname>` — releases
  com o mesmo nome em namespaces diferentes não colidem (issue #20); o
  `install` re-deriva o nome do namespace real. Workload identity das nuvens via valores:
  `serviceAccount.annotations` (IRSA `eks.amazonaws.com/role-arn`, GKE
  `iam.gke.io/gcp-service-account`, Entra
  `azure.workload.identity/client-id`), `podLabels` (somado aos selector
  labels — Entra exige `azure.workload.identity/use: "true"`) e
  `podAnnotations`; exemplos no README do chart.
- `.goreleaser.yaml`, `Makefile`, `Dockerfile` (imagem de produção),
  `Dockerfile.session` (container de sessão: `make build-session`),
  `SESSION.md` (bootstrap de sessão — aponta para este arquivo),
  `.github/workflows/` (test + docker-build + release).

## 3. Decisões de arquitetura (resumo)

- syft + grype como bibliotecas embutidas; versões pinadas: grype v0.122.1
  (syft v1.57.2, stereoscope v0.4.2, clio v0.1.2), client-go v0.37.3;
  toolchain Go ≥ 1.27.4 (go.mod; fix da stdlib CVE-2026-97054). →
  `docs/adr/0001`
- Banco grype v6 via curator + flag `--grype-db-direct-download`. → `docs/adr/0002`
- Fail-fast quando o banco está indisponível e o download falha. → `docs/adr/0003`
- `scan --in-cluster` (pod one-shot, `--hold`, download via exec, polling de
  logs). → `docs/adr/0004`
- Formato de log com `arquivo:linha` relativo ao repo e `[customer/cluster]`.
  → `docs/adr/0005`
- Pipeline: discovery k8s (pods incl. init/ephemeral; imagePullSecrets de
  pod.spec + ServiceAccount) → credenciais `registryauth` → `pkg.Provide()`
  (SBOM syft + pacotes grype) → matchers grype (stock CPEs, dpkg epoch zero,
  rpm epoch auto) → Store em memória → SPA/API.
- Resultados **apenas em memória** durante a execução; com `--state-dir`
  (o deployment instalado usa `/data/state`) o estado — resultados,
  stats e docs VEX da UI — é salvo em `state.json` (atômico) após cada
  scan bem-sucedido e restaurado no startup (marcado como `restored` no
  status; com `persistence.enabled` no chart sobrevive à troca do pod).
  Em instalações (install/chart), `--leader-election` elege um único
  líder de scan via Lease — só o líder escaneia; réplicas não-líder
  servem o estado restaurado e `/api/scan` responde 503.
- **Clusters no SPA**: barra no topo gerencia clusters (adicionar com nome +
  kubeconfig colado, selecionar cluster/context, remover); o cluster do
  startup é a entrada inicial; o scan sempre mira o cluster selecionado
  (`Scanner.RunOnce(ctx, client)` — client por execução); trocar
  cluster/context limpa os resultados; clusters e kubeconfigs ficam só em
  memória (a API nunca devolve o conteúdo dos kubeconfigs).
- **Cancelar scan**: durante o scan o botão vira "Cancel scan";
  `POST /api/scan/cancel` chama o `Store.CancelScan()` (cancel registrado
  atomicamente no `TryStartScan(cancel)`), que cancela o contexto, marca
  as imagens "scanning"/"queued" como **"canceled"** (novo status) e liga
  o flag `cancelling` (no payload de `/api/status`) até o `FinishScan` —
  o SPA só mostra "Cancelling…" e bloqueia o botão após o backend
  confirmar; o próximo `TryStartScan` devolve as imagens "canceled" para
  "queued"; o cancelamento nunca vira erro de DB (`context.Canceled` é
  ignorado pelos chamadores).
- Ao fim de cada scan, taxas de erro de acesso por registry
  (`ScanStats.Registries`: erro de acesso = falha na fase syft/pull, erro com
  prefixo `"syft: "`) são logadas (WARNING quando há erros) e exibidas na SPA
  e nos HTML exportados.

## 4. Build, teste e execução

- `make build` = `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)"` (VERSION no Makefile — hoje 0.4.1).
- `make test` = `go test -race -count=1 ./...` (sempre `-count=1`: o cache do
  Go pode repetir falhas velhas; `-race` iguala o local ao CI).
- `make vet` — rodar também `go vet -tags integration ./...`.
- `make manifests` — regenera `deploy/` do chart (requer helm; o CI falha
  se o output commitado estiver desatualizado); `make bump` roda o
  manifests e commita `deploy/` junto.
- `make docker-build` = `goreleaser release --clean --snapshot` (o Makefile
  exporta `IS_LATEST ?= false`; os templates do goreleaser FALHAM se a env
  `IS_LATEST` não existir).
- Testes de integração: `go test -tags integration -run TestScanAlpine
  ./internal/scanner` com `CIS_TEST_DB_DIR` apontando para um dir com o banco
  grype. TestScanAlpine (alpine:3.20 real) espera 14 artifacts e 6 CVEs,
  incl. CVE-2025-60876.
- Quirks do sandbox de dev: sem make/docker/sudo/python3/kubectl/kind; usar
  `export PATH=/home/deepseek/.local/bin:/home/deepseek/.local/go/bin:$PATH`;
  o sandbox reseta e apaga `/workspace` e `/home/deepseek/.local` (reinstalar
  o Go; cache de módulos baixa de novo no primeiro build); após reset o
  `/workspace` pode ficar do uid 1000 — o usuário roda `! chmod 777 /workspace`.
  Banco grype cacheado em `/tmp/artifactor-direct-test` (v6.1.10, ~3,2GB,
  morre no reset).
- Sessões: `make build-session` (container dev, usuário do host — com Go,
  make/gcc, git, curl, jq, kubectl v1.37, helm v3.19.4 (pinado ao job
  `manifests` do CI), grype CLI v0.121.0, python3 + pip
  e o CLI DeepSeek Code `@qingj/deepseekcode` instalado dentro da imagem,
  exposto como `deepseek`, além do plugin security-guidance em
  /session/plugins) e `make start-session` (sessão DeepSeek Coder com
  `SESSION.md` como contexto inicial; carrega o plugin security-guidance via
  `--plugin-dir`; repo montado em /workspace; sem dependências do host;
  `DEEPSEEK ?= deepseek`).
- Graphify (mapa do repo em `graphify-out/`: graph.json/graph.html/
  GRAPH_REPORT.md; skill `/graphify`; o hook post-commit instalado por
  `graphify hook install` atualiza o mapa a cada commit). O harness da
  sessão exporta `DEEPSEEK_BASE_URL` apontando para o endpoint
  Anthropic-format (`.../anthropic`), incompatível com o cliente OpenAI
  do graphify — rodar o mapeamento com:
  `DEEPSEEK_BASE_URL=https://api.deepseek.com GRAPHIFY_DEEPSEEK_MODEL=$DEEPSEEK_MODEL graphify extract /workspace --backend deepseek`

## 5. Referência de CLI (scan é o subcomando padrão)

- Exports (one-shot, sai ao final): `--export-html`, `--export-sbom`,
  `--export-grype`, `--export <dir>` (scan.html + sbom/ + grype/ + CSV),
  `--export-csv`; `--open <cmd>` abre o scan.html depois (`${FILE}`
  substituído; default `xdg-open`).
- `--from-sbom <file|dir>` — scan só-grype de SBOMs locais (sem cluster).
- `--vex <arquivo|diretório>` (env `VEX` separada por vírgulas; flag
  repetível) — documentos VEX (OpenVEX/CSAF) que ignoram CVEs
  (`not_affected`/`fixed`); um diretório contribui com todos os arquivos
  diretos (não recursivo). Um processador por arquivo (a lib não expõe a
  origem por documento) marca as CVEs ignoradas com `vexStatus`/`vexFile`;
  o SPA mostra badge VEX + nome do arquivo e o checkbox "Hide VEX
  excluded" esconde as linhas (`exclude-vex=1` na API, vale para o CSV e
  snapshot). Rejeitado com `--in-cluster` (arquivos locais). A UI também
  gerencia documentos VEX (`/api/vex`): upload (OpenVEX/CSAF) e remoção
  reprocessam as CVEs na hora via `Scanner.ReprocessVex`, que re-aplica o
  VEX sobre os **matches crus guardados por imagem** (sem pull, sem DB,
  sem refazer SBOM); diálogo com resumo, seleção, copy (Ctrl+C), download
  e remove. Arquivos enviados ficam só em memória (+ temp file).
- Discovery/scan: `--namespace a,b` (env `NAMESPACE`; além de limitar o
  discovery, restringe o seletor de namespaces da UI — a seleção nunca
  escapa da flag), `--label-selector <sel>` (filtra os
  pods do discovery por label selector do Kubernetes; vazio = todos),
  `--state-dir` (env `STATE_DIR`, vazio = desligado; o deployment usa
  `/data/state`) — salva `state.json` após cada scan bem-sucedido e
  restaura no startup (resultados, stats, docs VEX; status
  `restored`), `--leader-election` (env `LEADER_ELECTION`, default
  `false`; `true` no deployment) — elege o líder de scan entre réplicas
  via Lease `coordination.k8s.io`/`artifactor-leader` (só em modo
  in-cluster; só o líder escaneia — botão/intervalo/scan-on-start — e
  não-líder responde 503 no `/api/scan`; falha do lease degrada para
  líder único),
  `--scan-interval`, `--scan-on-start` (dispara um scan assim que o banco
  grype fica pronto; default `false` no CLI e `true` no deployment/chart —
  sem banco disponível o trigger é pulado com warning, sem erro de scan),
  `--go-main-module-pseudo-versions` (env `GO_MAIN_MODULE_PSEUDO_VERSIONS`,
  default `false`; liga a comparação do main module Go com pseudo-versão
  no matcher golang — sem a flag esses pacotes são pulados e expostos
  como `unevaluatedPackages` por imagem no SPA/API), `--go-symbols` (env
  `GO_SYMBOLS`, default `true`; captura símbolos de função de binários Go
  (pclntab) no SBOM do syft — `CaptureSymbols=all`, o mesmo que o grype
  CLI — para o matcher golang casar em granularidade de função em vez de
  módulo, reduzindo falsos positivos em módulos Go; `false` economiza
  tempo/memória. O warning do grype de binários sem símbolos é colapsado
  em uma linha por scan com contagem — `finishScanStats` +
  `grypelog.go`),
  `--concurrency`,
  `--scan-timeout`, `--platform`, `--keep-sbom`, `--ecr-auth`, `--gcp-auth`
  (GKE Workload Identity), `--azure-auth` (Entra Workload ID),
  `--insecure-skip-tls` (registries, refresh do names.json e downloads
  diretos do DB).
- Banco: `--db-dir` (default = o diretório do próprio grype CLI,
  `~/.cache/grype/db` via `os.UserCacheDir()` — reusa um banco já baixado
  pelo grype; fallback `$HOME/.cache/grype/db`, depois `grype-db`),
  `--db-auto-update`, `--db-refresh-interval`,
  `--db-ca-cert <pem>`, `--grype-db-direct-download`,
  `--ignore-grype-db-unavailable` e `--db-url`/`DB_URL` (base URL da
  distribuição do banco — mirror interno p/ air-gapped; vale para o
  curator e o download direto, exports e o pod `--in-cluster`).
- `--customer-name`/`--cluster-name` — exibidos como `[customer/cluster]` em
  todas as linhas de log.
- In-cluster: `--in-cluster`, `--in-cluster-force`, `--in-cluster-keep`
  (mantém pod/ConfigMap ao sair e imprime o comando kubectl de remoção
  manual), `--in-cluster-image`, `--openshift`, `--image-pull-policy`
  (política do pod; no `install` sobrescreve o deployment),
  `--in-cluster-resources` (entradas `(requests|limits).(memory|cpu)=<quantidade>`
  que sobrescrevem os defaults requests 100m/256Mi e limits 2/4Gi). Flags ocultas: `--export-tar` (.tar.gz no pod),
  `--hold` (mantém o container vivo); subcomando oculto `cat` (streams um
  arquivo do pod para stdout).
- `install`: `--dump`, `--dry-run`, `--image`, `--image-pull-policy`,
  `--namespace`, `--customer-name`/`--cluster-name` (env do deployment),
  `--openshift` (SCC+RBAC), `--service-monitor` (ServiceMonitor do
  Prometheus Operator apontando para a porta `metrics` 9090 + PrometheusRule
  com alertas `ArtifactorImageCriticalCVEs`/`ArtifactorImageHighCVEs` sobre
  `artifactor_image_cve` — requer os CRDs `monitoring.coreos.com`),
  `--db-ca-cert` (ConfigMap + mount),
  `--image-token-env[=VAR]` (imagePullSecret do ghcr.io a partir de GH_TOKEN
  ou GITHUB_TOKEN).
- Atualização: no início do `scan` (fora do pod), verifica o último release
  do GitHub e pergunta se quer substituir o binário local pelo novo (baixa o
  asset `artifactor_<os>_<arch>.tar.gz` do release, extrai o binário e usa
  `sudo install` quando o diretório não é gravável); `--no-check-update-version`
  (env `NO_CHECK_UPDATE_VERSION`) pula o check; nunca bloqueia o scan (falha
  de rede vira aviso).
- Auto-open do SPA: no `scan` local (servidor servindo o SPA — nunca em
  `--in-cluster`/`install`/`uninstall`/exports), o navegador padrão abre em
  `http://127.0.0.1:<port>/` logo após o servidor subir (xdg-open/open/cmd
  start); skips: `--no-open-browser` (env `NO_OPEN_BROWSER`), pod
  (`KUBERNETES_SERVICE_HOST`) e execuções sem TTY no stdin; falha vira
  aviso com a URL para abrir manualmente.
- `--metrics-listen <[ip][:porta]>` (env `METRICS_LISTEN`) — endereço do
  endpoint Prometheus `GET /metrics` (IP e porta opcionais; defaults
  `0.0.0.0:9090`; aceita `ip`, `:porta`, `porta`, `ip:porta`, `[ipv6]`,
  `[ipv6]:porta` e IPv6 nu); servidor separado do SPA, só no caminho que
  serve HTTP (nunca em `--in-cluster`/exports); porta inválida é fatal no
  startup; bind falho vira aviso e o scan segue (o deployment expõe a porta
  9090 como `metrics` no Service).
- `--metrics-cve-detail` (env `METRICS_CVE_DETAIL`, default `true`) —
  exporta as séries por-CVE `artifactor_image_cve` e
  `artifactor_image_cve_vex_suppressed` além das contagens agregadas
  `artifactor_image_vulnerabilities`; `false` reduz a cardinalidade
  (dashboards/alertas só precisam das contagens) — o deployment do
  `install` e o chart enviam `false`.
- `--access-log` (env `ACCESS_LOG`, default `false`) — liga/desliga o
  access log dos servidores HTTP (SPA/API e métricas); o deployment
  instalado roda com `ACCESS_LOG=true`.
- `--help`/`-h`/`help` na raiz lista os subcomandos.

## 6. Banco de vulnerabilidades do grype — conhecimento crítico

- A distribuição da anchore serve um único arquivo `.tar.zst`
  multi-plataforma (`latest.json` com schemaVersion/path/checksum). O
  downloader da lib grype v0.121.0 (só xz) não suportava esse formato; o
  grype v0.122.1 já extrai `.tar.zst` (mholt/archives). O
  `--grype-db-direct-download` continua disponível como alternativa
  (net/http puro; honra `--insecure-skip-tls` e `--db-ca-cert`; verifica
  sha256; extrai zstd+tar; hidrata; grava `import.json`; rename atômico
  para `<db-dir>/6`).
- O primeiro download é grande (~3GB hidratado); o init roda em goroutine de
  fundo para o HTTP subir logo.
- Updates automáticos (init e `--db-refresh-interval`) são throttled por uma
  janela de **2h**: o arquivo `<db-dir>/6/last_update_check` (RFC3339,
  escrito pelo curator do grype e pelo download direto) grava o último check
  bem-sucedido e o check é pulado (sem rede) dentro da janela. O botão 🗘 no
  chip do DB (`POST /api/db/update`) força o check (`DBOptions.Force`:
  download direto pula o gate; curator usa `UpdateCheckMaxFrequency=0`).
- A fase de **hydration** é logada nos dois caminhos: o download direto loga
  `hydrating vulnerability database ...` antes do `dbv6.Hydrater()`; o
  caminho do curator reporta as fases só no event bus (partybus) — um
  watcher (`watchDBUpdate`/`logDBUpdateStages` em `grypedb.go`, via
  `grype.SetBus` + `parsers.ParseUpdateVulnerabilityDatabase`) assina o
  evento `UpdateVulnerabilityDatabase` e loga o início da hidratação e o
  tempo gasto ao terminar (a rehidratação do `Reader()` já loga
  "rehydrating DB" pela lib).

## 7. Scan in-cluster (`scan --in-cluster`)

- Cria um pod one-shot `artifactor-scan` no ns `artifactor` (+ namespace/SA/
  ClusterRole/ClusterRoleBinding quando faltam) com as mesmas flags:
  `--export`→`/data/report`, `--db-dir`→`/data/db` reescritos (o root fs do
  container é read-only para uid/gid 65532 — o espaço gravável são os
  emptyDirs `/data` (sizeLimit 8Gi) e `/tmp` (sizeLimit 4Gi), com fsGroup
  65532; mesma hardening e `ephemeral-storage` 4Gi/12Gi do deployment).
- `--db-ca-cert` é copiado para o pod via ConfigMap `artifactor-db-ca`
  (montado em `/etc/artifactor/ca`).
- O pod empacota o diretório do relatório em `.tar.gz` (atômico: `.part` +
  rename, via `--export-tar` oculto) e mantém o container vivo (`--hold`
  oculto, sai com SIGTERM) até o CLI baixar via exec do `artifactor cat`
  oculto (remotecommand).
- Logs do pod (stdout+stderr fundidos pelo runtime) são exibidos localmente
  por POLLING a cada 2s: cada poll relê o log do início e pula as linhas já
  exibidas pelo **número da última linha registrada** (o resume por
  `SinceTime` era frágil — o parse do timestamp quebrava com o prefixo
  `[customer/cluster]` e a conexão caída repetia o log inteiro) — o ambiente
  NÃO entrega streams follow de longa duração; exec funciona.
- Pod/ConfigMap existentes são sobrescritos e removidos só após perguntar;
  `--in-cluster-force` pula os prompts; `--openshift` aplica o SCC +
  ClusterRole/ClusterRoleBinding `artifactor-scc` (o SCC não está no scheme
  do client-go — tratado como unstructured via dynamic client).
- Requer `--export <dir>`; `--from-sbom` e os demais `--export*` são
  rejeitados; `--open` funciona no relatório baixado; o `.tar.gz` fica em
  `<dir>.tar.gz` e é extraído no diretório do export.
- A imagem do pod precisa ser ATUAL (com `--hold`/`--export-tar`/`cat`) —
  passe `--in-cluster-image` ou atualize `deploy/deployment.yaml`.

## 8. Convenções

- **Formato de log** (logx): toda linha é
  `artifactor: [customer/cluster] AAAA/MM/DD HH:MM:SS arquivo:linha: mensagem`
  — `arquivo:linha` é o path do chamador relativo ao repo (arquivos fora do
  repo, ex. lib grype, mostram os dois últimos componentes do path).
  Mensagens fatais do pacote main passam por `fatalf()` (mesmo formato).
- **Access log**: uma linha por request nos servidores HTTP (SPA/API e
  métricas) — `http: <método> <path> <status> <duração> <bytes>B <remote>`
  — via middleware `api.AccessLog` (status/bytes capturados por writer
  wrapper, duração em ms/µs); `GET /healthz` (probes do K8s) é pulado.
  Habilitado por `--access-log` (env `ACCESS_LOG`, default false); o
  deployment instalado usa `ACCESS_LOG=true`.
- Mensagens de commit: resumo curto imperativo em inglês + corpo;
  trailer `Co-Authored-By` no final (veja o git log).
- NÃO sobrescrever a identidade git repo-local (Mateus Caruccio
  <mateus.caruccio@getupcloud.com>) nem o remote origin.
- Não commitar artefatos locais não rastreados. Os arquivos rastreados
  são definidos externamente, sempre pelo usuario.
- **NÃO commitar automaticamente após implementar um issue** — o commit
  só acontece quando o usuário pedir explicitamente.
- **CHANGELOG.md**: cada feature notável entra na seção `[Unreleased]`
  assim que é implementada (correções cosméticas não são listadas); no
  release, a seção vira a versão nova com a data.

## 9. Imagens Docker (conhecimento)

- Produção (`./Dockerfile`): base `gcr.io/distroless/static-debian12:nonroot`
  (sem shell nem gerenciador de pacotes — CA certs e tzdata já vêm na
  imagem; a ausência de pacotes de SO zera as CVEs da base, issue #33);
  uid/gid `nonroot` = 65532 (exigidos pelo deployment K8s —
  `runAsUser`/`runAsGroup` — e pelo SCC do OpenShift); stage `alpine:3.24`
  usado só para criar `/data` com ownership 65532 (o `docker run` sem
  volume continua funcionando; no K8s o emptyDir é montado por cima);
  `WORKDIR /data`; `DB_DIR=/data/db`, `PORT=8080`;
  `ENTRYPOINT ["/usr/local/bin/artifactor", "scan"]`. Binário estagiado
  pelo GoReleaser (`$TARGETPLATFORM/artifactor`), multi-arch
  linux/amd64+arm64, publicado em ghcr.io/getupcloud/artifactor. **Sem
  shell no pod**: debug via `kubectl exec sh` não existe (o `artifactor
  cat` continua funcionando). O workflow docker-build roda um gate grype
  (pinado ao go.mod) que falha em qualquer CVE crítica ou alta fixável na
  imagem publicada.
- Padrão "usuário do host" (imagens locais cujos mounts devem manter a
  ownership do host): `ARG UID=1000/GID=1000` → `adduser -u ${UID}` +
  `chown ${UID}:${GID} <workdir>` + `USER ${UID}:${GID}`, com
  `--build-arg UID=$(id -u) --build-arg GID=$(id -g)`. O container de sessão
  (`Dockerfile.session`) usa exatamente esse padrão.
- CI: workflow test em todo pull request e push no main (gofmt, `go vet ./...`
  e `go test -race -count=1 ./...`; os testes de integração ficam fora por
  causa da tag `integration`); workflow docker-build a cada push no main
  (tags :main, :<sha>, :latest — IS_LATEST="true"); workflow release manual
  (lê VERSION, falha se a tag existir, publica :latest só para a versão mais
  nova); auth no ghcr.io prefere o secret GHCR_PAT, fallback GITHUB_TOKEN.
  Os releases publicam também os archives `artifactor_<os>_<arch>.tar.gz`
  (seção `archives` do goreleaser) — são o que o self-update do CLI baixa.

## 10. Restrições e pegadinhas

- `kubectl exec` só funciona em containers RUNNING — por isso o `--hold` no
  pod in-cluster.
- Streams follow de logs podem não funcionar em alguns ambientes — usar
  polling (já implementado).
- Fontes de imagem apenas-registry: imagens inalcançáveis ficam com status
  error (sem fallback kubelet/node-runtime ainda).
- Relatórios são em memória; reiniciar o servidor perde resultados. O
  **histórico de scans** (`--history-dir`) é a exceção: fica em disco e
  sobrevive a restarts do container (emptyDir `/data`); no chart, com
  `persistence.enabled` num PVC, sobrevive também à troca do pod (issue #3).
- Sandbox: `go test` com `-count=1`; tag integration não coberta pelo
  `go vet` comum; a ferramenta grep pode quebrar após resets (usar grep do
  bash).

## 11. Ideias futuras / trabalho pendente

- Fallback kubelet/node-runtime para imagens inalcançáveis via registry.
- Watch por informers (rescan automático em mudanças) em vez de só intervalo.
- UI de override de credenciais por imagem.
- Persistência de resultados (disco/DB) em vez de só memória.
- Persistência dos clusters adicionados (hoje morrem com o processo, como os
  resultados).
- (Concluído recentemente: --in-cluster, taxas de erro por registry, prefixo
  [customer/cluster], --openshift, --image-pull-policy, download direto do
  DB, política fail-fast do DB, formato de log com arquivo:linha, check de
  atualização de versão no início do scan, gerenciamento de clusters no SPA,
  cancelamento do scan pela UI, auto-open do SPA no navegador, métricas
  Prometheus em `--metrics-listen` 0.0.0.0:9090, status no chip do header
  (fases do scan "Discovering/Scanning images" — `discovering` no
  status —, "Updating vulnerability DB" (`db.updating` no status),
  "Backend connection error" e Idle), paginação + sort na tabela de CVEs
  (server e snapshot), access log
  dos servidores HTTP (SPA, API e métricas), suporte a VEX (`--vex`,
  indicador e filtro no SPA), gestão de VEX na UI (upload + reprocessamento
  sem rescan + diálogo com copy/download), GKE Workload Identity
  (`--gcp-auth`) e Microsoft Entra Workload ID (`--azure-auth`), PURL e
  localização do artefato afetado nas CVEs (colunas `PURL`/`Location` no
  CSV; bloco do artefato na expansão da linha com labels por kind —
  `package:`/`filename:`/`metadata:`/`path:` —, `purl:` e título
  "DESCRIPTION"; `artifact.purl`/`artifact.locations` no grype JSON
  exportado), toggle para esconder a sidebar de imagens e expandir a área
  de CVEs, TTL de 2h nos updates automáticos do banco (`last_update_check`)
  e botão 🗘 no chip do DB para atualizar na hora, Helm chart em
  `chart/artifactor/`, root filesystem read-only + `runAsGroup` 65532 com
  emptyDir `/tmp` (`TMPDIR=/tmp`, sizeLimit 4Gi) no chart, no deployment
  do `install`, no pod in-cluster e no SCC, sizeLimit 8Gi no `/data` +
  `ephemeral-storage` request/limit 4Gi/12Gi (contabilização dos
  emptyDirs no scheduler), visibilidade dos main modules Go com
  pseudo-versão (`unevaluatedPackages` por imagem no SPA/API) +
  `--go-main-module-pseudo-versions`, modo RBAC namespaced no chart
  (`rbac.scope`/`rbac.namespaces`: Role/RoleBinding por namespace em
  vez do get cluster-wide de secrets), métricas sem o label `last_scan`
  (gauge `artifactor_image_last_scan_timestamp_seconds` + rules com
  `humanizeTimestamp` no description), CVEs suprimidas por VEX fora de
  `artifactor_image_cve` (gauge `artifactor_image_cve_vex_suppressed`),
  contagem de CVEs por severidade/fix com detail opcional
  (`artifactor_image_vulnerabilities` + `--metrics-cve-detail`, default
  false no deployment/chart) e PrometheusRules do chart configuráveis
  (`prometheusRule.severities`, `fixableOnly`, `kevOnly`,
  `namespaceSelector`,
  `excludeNamespaces`, `for`) sobre a contagem, métricas de self-health
  com o client oficial do Prometheus (`artifactor_build_info`,
  collectors Go/process, `artifactor_scan_runs_total{result}`,
  `artifactor_scan_duration_seconds`, `artifactor_scan_in_progress`,
  `artifactor_last_successful_scan_timestamp_seconds`,
  `artifactor_image_scan_errors_total{registry}`,
  `artifactor_registry_scan_error_ratio{registry}`,
  `artifactor_grype_db_built_timestamp_seconds` e
  `artifactor_grype_db_update_failures_total`) + meta-alertas
  `ArtifactorNoRecentScan`/`ArtifactorGrypeDBStale`/
  `ArtifactorRegistryErrors`/`ArtifactorDown`, workload identity no
  chart (`serviceAccount.annotations`, `podLabels` — somados ao
  selector — e `podAnnotations`, com exemplos de IRSA/GKE/Entra no
  README do chart), single source of truth dos manifests (`deploy/`
  gerado do chart via `make manifests` + gate de CI, ADR-0006),
  captura de símbolos de binários Go (`--go-symbols`, default true —
  matcher golang em granularidade de função; warning agregado por scan
  com contagem), imagem de produção distroless + toolchain Go 1.27.4 +
  gate grype no docker-build (0 críticas/altas fixáveis na própria
  imagem, issue #33), KEV + EPSS nas CVEs (campos `kev`/`epss`/
  `epssPercentile` do metadata do grype; badge/coluna/filtros no SPA e
  no snapshot; filtros `kev=1`/`epssMin` e sort `epss` na API/CSV;
  label `kev` em `artifactor_image_vulnerabilities` +
  `prometheusRule.kevOnly`, issue #29), CVSS e origem da severidade
  nas CVEs (`cvss`/`severitySource` no API/CSV/UI + seção "How
  severity is chosen" nos READMEs, issue #41), seletor de namespaces
  na cluster bar — picker multi-select que limita o scan aos
  namespaces escolhidos (intersecção com `--namespace`; reset ao
  trocar cluster/context; `namespaces` get/list no ClusterRole),
  botão/diálogo "Affected Resources" na barra de filtros (recursos de
  workload afetados pelas CVEs filtradas — lista expansível por
  `kind/name` + namespace com as CVEs; URL do endpoint `/api/affected-resources`
  no topo do diálogo; funciona offline no snapshot/histórico;
  `jobs` get/list no ClusterRole),
  estado persistido (`--state-dir`/`STATE_DIR` com `state.json` atômico,
  restore no startup marcado "restored", docs VEX incluídos) + leader
  election nas instalações (`--leader-election`/`LEADER_ELECTION`, Lease
  `artifactor-leader`, RBAC `leases`; só o líder escaneia).)
