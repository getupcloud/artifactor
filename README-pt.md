# Artifactor

Web app (Pod + Service no Kubernetes) que escaneia **todas as imagens de contêiner rodando no cluster** em busca de CVEs, usando **syft** e **grype como bibliotecas Go embutidas** (nenhum binário externo é instalado) e o **client-go oficial** para falar com a API do cluster via `kubernetes.default.svc`.

O resultado é apresentado em uma **SPA** (Single-Page Application) que permite filtrar os CVEs pelos **nomes dos artefatos (pacotes) encontrados pelo syft**, por severidade e por ID de CVE, e priorizá-los por **KEV** (catálogo Known Exploited Vulnerabilities da CISA — badge e filtro "KEV only") e **EPSS** (probabilidade de exploração nos próximos 30 dias — coluna ordenável e filtro de EPSS mínimo).

> [!IMPORTANT]
> O comando deve ser executado a partir de um local que tenha acesso tanto a API do cluster através do `kubeconfig`, quanto dos `registros de imagens` de containers que executam no cluster.
> As credenciais de cada registro são coletadas durante a execução, baseado no campo `imagePullSecrets` de cada Pod, ou através das identidades de workload da nuvem: `IRSA` no EKS, **GKE Workload Identity** e **Microsoft Entra Workload ID** (AKS).

## TL;DR;

Baixe o ultimo binário em [release](https://github.com/getupcloud/artifactor/releases) e execute o scan:

```
$ wget https://github.com/getupcloud/artifactor/releases/download/v0.4.5/artifactor_0.4.5_linux_amd64.tar.gz
$ tar xzvf artifactor_0.4.5_linux_amd64.tar.gz artifactor

## Para rodar localmente (seu host precisa acessar os repositorios de imagens)
$ ./artifactor scan --export my-cluster

## Para rodar em um POD no cluster - o relatório é transferido para seu host local
$ ./artifactor scan --export my-cluster --in-cluster

## Abr o relatório local
$ xdg-open my-cluster/scan.html
```

> [!TIP]
> Se o chrome estiver quebrando, use o firefox. Relatórios grandes (>=1GB total) podem não ser carregados devidamente no chrome.
> Outra opção é fazer o scan limitado a um ou mais namespaces usando a flag `--namespace ns1,ns2,...`.

O diretorio `my-cluster` é criado com o relatorio estático e auto-contido do scan completo. Basta abrir o arquivo `scan.html` gerado.
Os arquivos usados na análise também estão disponíveis nos diretórios `sbom/` e `grype/`.

> [!TIP]
> Arquivos SBOM podem ser usados posteriormente para scan usando diretamente o grype com o comando `grype path/to/file.sbom`.

Abaixo está a arvore de arquivos criadas com o scan apenas dos namespaces `flux-system` e `metallb-system`:

```
$ ./artifactor --namespace flux-system,metallb-system --export my-cluster
$ tree my-cluster/
my-cluster/
├── grype
│   ├── ghcr.io_fluxcd_helm-controller_v1.1.0.grype.json
│   ├── ghcr.io_fluxcd_image-automation-controller_v0.39.0.grype.json
│   ├── ghcr.io_fluxcd_image-reflector-controller_v0.33.0.grype.json
│   ├── ghcr.io_fluxcd_kustomize-controller_v1.4.0.grype.json
│   ├── ghcr.io_fluxcd_notification-controller_v1.4.0.grype.json
│   ├── ghcr.io_fluxcd_source-controller_v1.4.1.grype.json
│   ├── quay.io_frrouting_frr_10.4.3.grype.json
│   ├── quay.io_metallb_controller_v0.16.1.grype.json
│   ├── quay.io_metallb_frr-k8s_v0.0.25.grype.json
│   └── quay.io_metallb_speaker_v0.16.1.grype.json
├── sbom
│   ├── ghcr.io_fluxcd_helm-controller_v1.1.0.sbom.json
│   ├── ghcr.io_fluxcd_image-automation-controller_v0.39.0.sbom.json
│   ├── ghcr.io_fluxcd_image-reflector-controller_v0.33.0.sbom.json
│   ├── ghcr.io_fluxcd_kustomize-controller_v1.4.0.sbom.json
│   ├── ghcr.io_fluxcd_notification-controller_v1.4.0.sbom.json
│   ├── ghcr.io_fluxcd_source-controller_v1.4.1.sbom.json
│   ├── quay.io_frrouting_frr_10.4.3.sbom.json
│   ├── quay.io_metallb_controller_v0.16.1.sbom.json
│   ├── quay.io_metallb_frr-k8s_v0.0.25.sbom.json
│   └── quay.io_metallb_speaker_v0.16.1.sbom.json
└── scan.html

3 directories, 21 files
```

## Como funciona

1. **Descoberta (client-go)**: lista os Pods de todos os namespaces e coleta as imagens de `containers`, `initContainers` e `ephemeralContainers`, registrando também o **namespace e o controller** (Deployment/StatefulSet/DaemonSet/Job…) dono de cada Pod (via ownerReferences + ReplicaSets).
2. **imagePullSecrets**: para cada Pod, resolve `spec.imagePullSecrets` **e** os `imagePullSecrets` do ServiceAccount do Pod. Os payloads `.dockerconfigjson`/`.dockercfg` são decodificados e as credenciais são mapeadas para o registry de cada imagem (ex.: `index.docker.io`, `ghcr.io`). As credenciais são injetadas no pull feito pelo syft via `image.RegistryOptions`.
3. **SBOM (syft)**: `pkg.Provide(...)` gera o SBOM da imagem — o syft baixa a imagem diretamente do registry usando as credenciais do passo 2.
4. **CVEs (grype)**: o banco de vulnerabilidades do grype (v6) é baixado/atualizado na inicialização e os pacotes do SBOM são casados contra ele com `VulnerabilityMatcher.FindMatchesContext`.
5. **API + SPA**: resultados ficam em memória e são servidos via API JSON + `index.html` (embutido no binário).

> **Atenção**: o scan puxa as imagens **do registry** (não do runtime do nó). O Pod precisa de acesso de rede aos registries — imagens em registries inacessíveis aparecem com status `error` na UI.

## Como a severidade é escolhida

Cada CVE carrega uma severidade, o(s) vetor(es) CVSS por trás dela e uma
**origem da severidade**. A regra, do grype:

1. a **severidade do vendor** do registro vence quando existe
   (advisories de distro, GitHub…);
2. quando o registro não tem severidade de vendor, a severidade é
   **derivada do score base CVSS** (NVD).

CVEs de módulos Go são o caso comum da segunda regra: os advisories Go
não trazem severidade de vendor, então o artifactor os reporta com a
severidade CVSS do NVD (ex.: CVSS 9.1 → `critical`). Ferramentas como o
Trivy reportam esses casos como `UNKNOWN` — é por isso que as contagens
de severidade divergem entre artifactor e Trivy em imagens com muito Go
(kube-apiserver, etcd, …).

A severidade exibida não muda — ela é documentada: expandir a linha da
CVE na SPA mostra as entradas CVSS e a origem da severidade; a API
(`/api/cves`, `/api/cves-page`) expõe `cvss`
(`[{source, version, vector, baseScore}]`) e `severitySource`
(`{namespace, fromCvss}`), e o CSV ganha as colunas `CVSS`, `Severity
Source` e `Severity From CVSS`.

## Estrutura

```
main.go                     wiring: flags, k8s client, DB, servidor HTTP, loop de scan
internal/k8s/               descoberta de imagens + resolução de imagePullSecrets
internal/registryauth/      parse do docker config JSON -> credenciais por registry
internal/scanner/           syft (SBOM) + grype (CVE) como bibliotecas; store em memória
internal/api/               API JSON + serve o SPA
web/index.html              SPA (vanilla JS, sem build)
deploy/                     namespace, SA, ClusterRole(Binding), Deployment, Service
chart/artifactor/           Helm chart (mesmos recursos do `artifactor install`)
Dockerfile / Makefile       build da imagem e automação
```

## Helm chart

Um Helm chart que instala os mesmos recursos do `artifactor install` vive em
[`chart/artifactor/`](chart/artifactor/README.md): ServiceAccount,
ClusterRole/ClusterRoleBinding, Deployment e Service, além de ServiceMonitor,
PrometheusRule, SCC/RBAC do OpenShift, ConfigMap do CA do banco e
imagePullSecret opcionais.

```
$ helm install artifactor ./chart/artifactor -n artifactor --create-namespace
```

Cada opção do deployment é um valor do chart (`image.tag`, `customerName`,
`clusterName`, `scanOnStart`, `scanInterval`, `concurrency`, `resources`,
`dbCaCert`, `imagePullSecret`, `serviceMonitor.enabled`,
`prometheusRule.enabled`, `openshift.enabled`, …) — veja o README do chart
para a lista completa.

## API

| Método | Rota | Descrição |
|---|---|---|
| GET | `/api/status` | modo do client k8s, estado do banco grype, se um scan está rodando |
| GET | `/api/images` | resumo por imagem: status, contagem de CVEs por severidade |
| GET | `/api/cves?image=&artifact=&severity=&exclude=&id=&fixed=&namespace=&kev=&epssMin=` | CVEs filtrados (artifact = substring do nome do pacote syft; `kev=1` mantém só CVEs do catálogo Known Exploited Vulnerabilities da CISA; `epssMin` mantém linhas com EPSS ≥ valor, 0..1) |
| GET | `/api/cves-page?…&page=1&pageSize=100&sort=&dir=` | CVEs paginados (mesmos filtros de `/api/cves`): `{rows, total, page, pageSize}`; `sort` é um de `cve`, `severity`, `package`, `version`, `image`, `matcher` ou `epss` e `dir` é `asc`/`desc` (vazio = ordem default severity/package/id); `page` faz clamp para a última página e `pageSize` é limitado a 500 |
| GET | `/api/affected-resources?…&detail=0` | os workloads (deployment/statefulset/daemonset/replicaset/job/cronjob — sem pods soltos) afetados pelas CVEs filtradas (mesmos filtros de `/api/cves`): `{url, objects:[{namespace, kind, name, cves:[{id, severity, cvss, epss, epssPercentile, severitySource}]}]}`, CVEs deduplicadas por objeto (maior severidade vence); a cadeia de owners (ReplicaSet → Deployment, Job → CronJob) é resolvida na descoberta, então cada recurso aparece uma vez; cada CVE inclui `cvss`, `epss`/`epssPercentile` e `severitySource` por padrão — `detail=0` os omite (o diálogo da UI pede o payload enxuto e tem um checkbox para ligar os detalhes) |
| GET | `/api/namespaces` | namespaces distintos dos workloads das imagens escaneadas |
| GET | `/api/artifacts?image=&q=` | nomes distintos de artefatos (pacotes) encontrados pelo syft |
| POST | `/api/scan` | dispara um rescan de todas as imagens |
| POST | `/api/db/update` | força uma atualização do banco grype em background (ignora a janela de 2h; 409 se já houver uma em andamento) |
| GET | `/api/history` | scans salvos (mais recente primeiro) com cluster/contexto e contagens de CVEs por severidade e total; vazio quando o histórico está desligado |
| GET | `/api/history/{name}` | snapshot completo (scan.json) de um scan salvo |
| GET | `/api/export` | baixa o relatório como um **único HTML auto-contido** (dados embutidos; funciona offline) |
| GET | `/healthz` | liveness/readiness |

## Monitoramento

Enquanto o servidor do scan roda (localmente ou no deployment instalado no cluster), um endpoint Prometheus `GET /metrics` é servido num listen separado — flag `--metrics-listen <[ip][:porta]>` (env `METRICS_LISTEN`), com IP e porta opcionais (defaults `0.0.0.0:9090`). O deployment expõe a porta 9090 como `metrics` no Service.

Métricas (formato text exposition, servido pelo client Go oficial do Prometheus):

| Métrica | Descrição |
|---|---|
| `artifactor_image_status{image,tag,status,namespace,kind,object}` | uma série por imagem **por instância de workload**: status `queued`/`scanning`/`scanned`/`error`, a imagem sem tag/digest, o workload (namespace, tipo e nome do objeto) |
| `artifactor_image_vulnerabilities{image,tag,namespace,kind,object,severity,fixed}` | contagem de **CVEs distintas por instância de workload**, em buckets por criticidade (`critical`/`high`/`medium`/`low`/`negligible`/`unknown`) e fixabilidade (`fixed="true"` quando pelo menos um match da CVE tem fix conhecido). Mesmas regras do `artifactor_image_cve`: deduplicação por CVE id (maior criticidade vence) e CVEs suprimidas por VEX excluídas — cardinalidade baixa, suficiente para dashboards e alertas |
| `artifactor_image_cve{image,tag,cve,severity,namespace,kind,object}` | uma série por CVE **por instância de workload** (deduplicada quando a mesma CVE atinge vários pacotes da imagem; vale a maior criticidade): CVE + criticidade. **Opcional** — exportada só com `--metrics-cve-detail` ligado (default `true` no CLI; o deployment instalado e o Helm chart enviam com `false`) |
| `artifactor_image_last_scan_timestamp_seconds{image,tag}` | uma série por imagem **escaneada** (omitida quando nunca escaneada): último scan com sucesso em segundos Unix (o horário é um valor, não um label, então rescans não recriam as demais séries) |
| `go_*` / `process_*` | **collectors padrão de runtime e processo Go** (GC, memória, goroutines, CPU/fds/memória do processo) — relevantes para um scanner que pode usar até 4 GiB de memória |
| `artifactor_build_info{version,goversion}` | informação de build do binário: versão do release e versão do runtime Go (1 = presente) |
| `artifactor_scan_runs_total{result}` | scans concluídos por resultado: `success`, `error` ou `canceled` |
| `artifactor_scan_duration_seconds` | histograma da duração dos scans concluídos (buckets 30s–1h) |
| `artifactor_scan_in_progress` | 1 enquanto um scan está em andamento, 0 quando ocioso |
| `artifactor_last_successful_scan_timestamp_seconds` | horário do último scan concluído com sucesso, em segundos Unix (sem série = nunca teve sucesso) |
| `artifactor_image_scan_errors_total{registry}` | falhas de acesso por registry, acumuladas entre os scans |
| `artifactor_registry_scan_error_ratio{registry}` | taxa de erro de acesso por registry no último scan (0..1) |
| `artifactor_grype_db_built_timestamp_seconds` | timestamp de build do banco grype em uso, em segundos Unix |
| `artifactor_grype_db_update_failures_total` | checks de update do banco grype que falharam |

Para integrar com o Prometheus Operator, `artifactor install --service-monitor` aplica, além do ServiceMonitor (scrape da porta `metrics` a cada 60s), uma PrometheusRule com alertas de CVE e **meta-alertas de self-health**:

- **ArtifactorImageCriticalCVEs** e **ArtifactorImageHighCVEs**: disparam quando uma imagem tem CVEs `critical` ou `high` (persistência de 5m), com label de rota `severity` e annotations com o workload, o namespace, a contagem de CVEs e o último scan. As rules contam sobre `artifactor_image_vulnerabilities`. No Helm chart os alertas são configuráveis: `prometheusRule.severities` (uma rule por severidade, default `[critical, high]`), `prometheusRule.fixableOnly` (só CVEs com fix conhecido), `prometheusRule.namespaceSelector`/`prometheusRule.excludeNamespaces` (regexps de namespace) e `prometheusRule.for` (default `5m`).
- **ArtifactorNoRecentScan** (só no chart, renderizado quando `scanInterval > 0`): sem scan bem-sucedido em 2× o intervalo — um scanner quebrado pareceria um cluster sem CVEs.
- **ArtifactorGrypeDBStale**: o banco grype foi construído há mais de `prometheusRule.dbStaleAfter` segundos (default `259200` = 3 dias).
- **ArtifactorRegistryErrors**: a taxa de erro de acesso de um registry (último scan) passa de `prometheusRule.registryErrorRatio` (default `0.2` = 20%).
- **ArtifactorDown**: o endpoint `/metrics` do artifactor está inalcançável (`up == 0` no job do ServiceMonitor).
- Os meta-alertas disparam com label `severity="warning"` e persistem por `prometheusRule.for`.

## VEX (Vulnerability Exploitability eXchange)

O artifactor aceita **documentos VEX** (**OpenVEX** ou **CSAF**) que marcam CVEs como `not_affected` ou `fixed`, reduzindo ruído de alerta/triagem para CVEs que não se aplicam a uma imagem (componente não usado, versão não explorável etc.).

- **CLI**: `--vex <arquivo|dir>` (repetível; env `VEX`, separada por vírgulas) carrega documentos no startup — um diretório contribui com todos os arquivos diretos (não recursivo); caminho inexistente ou formato não suportado falha no startup. Rejeitado junto com `--in-cluster` (os arquivos são locais). As CVEs ignoradas continuam aparecendo na SPA, marcadas com **badge VEX** e o nome do arquivo que as ignorou; o checkbox "**Hide VEX excluded**" as esconde (vale também para o CSV e o snapshot exportado).
- **Métricas**: CVEs suprimidas por VEX ficam **fora de `artifactor_image_cve`** (e das contagens `artifactor_image_vulnerabilities`), portanto não disparam os alertas de CVE; continuam visíveis no gauge `artifactor_image_cve_vex_suppressed{image,tag,cve,vex_status}` (também opcional, junto do `--metrics-cve-detail`).
- **UI**: os botões **+ Add VEX** e **VEX files** (cluster bar) enviam documentos OpenVEX/CSAF (≤ 1 MiB) **sem reiniciar**: ao adicionar/remover, os matches de CVE já calculados são reprocessados na hora — sem rescan, sem refazer SBOM, sem pull de imagem. O diálogo "VEX files" lista os documentos com resumo e permite selecionar cada um, copiar (Ctrl+C), baixar e remover — documentos `--vex` do startup também aparecem no diálogo (copiar/baixar), mas não podem ser removidos pela UI. Os arquivos enviados ficam **apenas em memória** (+ um temp file para o processador do grype) — a API nunca devolve o conteúdo, exceto no download explícito.

## Variáveis / flags

| Flag | Env | Default | Descrição |
|---|---|---|---|
| `--port` | `PORT` | `8080` | porta HTTP |
| `--metrics-listen <[ip][:porta]>` | `METRICS_LISTEN` | `0.0.0.0:9090` | endereço (IP e/ou porta, ambos opcionais) do endpoint Prometheus `GET /metrics` |
| `--metrics-cve-detail` | `METRICS_CVE_DETAIL` | `true` | exporta também as séries por CVE `artifactor_image_cve` e `artifactor_image_cve_vex_suppressed` (além das contagens agregadas `artifactor_image_vulnerabilities`); desligue para reduzir a cardinalidade — dashboards e alertas só precisam das contagens. O deployment instalado e o Helm chart enviam com `false` |
| `--access-log` | `ACCESS_LOG` | `false` | registra uma linha por request HTTP nos servidores SPA/API e de métricas (`GET /healthz` é pulado); o deployment instalado roda com `ACCESS_LOG=true` |
| `--namespace` | `NAMESPACE` | (todos) | restringe o scan a uma **lista de namespaces separados por vírgula** (`--namespace a,b`); vazio = todos |
| `--label-selector <sel>` | `LABEL_SELECTOR` | (todos) | restringe o discovery aos pods que casam com este **label selector do Kubernetes** (ex.: `app=web,tier in (frontend,api)`); vazio = todos os pods |
| `--scan-interval` | `SCAN_INTERVAL` | `0` | intervalo de rescan automático (`0` desliga) |
| `--scan-on-start` | `SCAN_ON_START` | `false` | roda um scan assim que o banco grype fica pronto, em vez de esperar pelo botão "Scan now" (o deployment e o Helm chart usam `SCAN_ON_START=true`; o ticker de `--scan-interval` continua valendo) |
| `--concurrency` | `CONCURRENCY` | `3` | scans paralelos |
| `--db-dir` | `DB_DIR` | diretório do próprio grype (`~/.cache/grype/db` no Linux, via cache do usuário) | diretório do banco de vulnerabilidades do grype (por padrão usa o mesmo diretório do CLI grype, reutilizando um banco existente) |
| `--db-url` | `DB_URL` | vazio (endpoint anchore) | URL base da distribuição do banco grype (`latest.json` + arquivo), ex. um mirror interno para clusters air-gapped |
| `--state-dir` | `STATE_DIR` | vazio (desligado) | salva os resultados do scan (`state.json`) neste diretório após cada scan bem-sucedido e os restaura no startup, para um restart servir os últimos resultados sem scan (o deployment instalado usa `/data/state`) |
| `--leader-election` | `LEADER_ELECTION` | `false` (`true` no deployment instalado) | elege um único líder de scan entre réplicas via Lease do Kubernetes: só o líder escaneia; réplicas não-líder servem o estado restaurado e rejeitam disparos de scan |
| `--db-auto-update` | `DB_AUTO_UPDATE` | `true` | baixa/atualiza o banco grype na inicialização |
| `--grype-db-direct-download` | `GRYPE_DB_DIRECT_DOWNLOAD` | `false` | baixa o banco grype e seus metadados (`latest.json` + arquivo) diretamente via HTTP(S), sem a biblioteca de download do grype; respeita `--insecure-skip-tls` e `--db-ca-cert` |
| `--ignore-grype-db-unavailable` | `IGNORE_GRYPE_DB_UNAVAILABLE` | `false` | continua servindo quando o banco grype não está disponível e não pôde ser baixado (os scans falham até ele ficar disponível); sem a flag, o artifactor encerra |
| `--go-main-module-pseudo-versions` | `GO_MAIN_MODULE_PSEUDO_VERSIONS` | `false` | compara o **módulo principal** Go contra os advisories mesmo quando a versão é uma pseudo-versão (`v0.0.0-…`): encontra CVEs que de outra forma são **puladas em silêncio** (aparecem como *not evaluated* por imagem), ao custo de falsos positivos (o VEX pode suprimi-los) |
| `--go-symbols` | `GO_SYMBOLS` | `true` | captura símbolos de função dos binários Go (pclntab) para o grype casar em **granularidade de função** em vez de módulo: menos falsos positivos em módulos Go; desligue para economizar tempo e memória de scan |
| `--in-cluster` | `IN_CLUSTER` | `false` | executa o scan **dentro do cluster** em um pod temporário com os mesmos parâmetros (requer `--export <dir>`); o relatório é empacotado em `.tar.gz` no pod, baixado via API do Kubernetes e extraído localmente |
| `--in-cluster-force` | `IN_CLUSTER_FORCE` | `false` | com `--in-cluster`: sobrescreve recursos existentes e remove tudo no fim **sem perguntar** |
| `--in-cluster-keep` | `IN_CLUSTER_KEEP` | `false` | com `--in-cluster`: **mantém** os recursos criados (pod e ConfigMap da CA) ao sair e imprime o comando `kubectl` para removê-los manualmente |
| `--in-cluster-image` | `IN_CLUSTER_IMAGE` | imagem do deployment | imagem do pod de scan (a imagem precisa conter o `artifactor` com suporte a `--export-tar` e ao subcomando interno `cat`) |
| `--image-pull-policy` | `IMAGE_PULL_POLICY` | `IfNotPresent` | `imagePullPolicy` do pod do `--in-cluster` (`Always`, `IfNotPresent` ou `Never`) |
| `--in-cluster-resources` | `IN_CLUSTER_RESOURCES` | `requests.cpu=100m,requests.memory=256Mi,limits.cpu=2,limits.memory=4Gi` | recursos (requests/limits de CPU/memória) do contêiner do pod do `--in-cluster`, como entradas `(requests\|limits).(memory\|cpu)=<quantidade>` separadas por vírgula (as entradas sobrescrevem os defaults) |
| `--openshift` | `OPENSHIFT` | `false` | com `--in-cluster`: aplica os manifests OpenShift/OKD (`SecurityContextConstraints` + RBAC) que permitem o pod de scan rodar (requer cluster-admin) |
| `--platform` | `PLATFORM` | `linux/<GOARCH>` | plataforma da imagem a escanear |
| `--scan-timeout` | `SCAN_TIMEOUT` | `15m` | timeout por imagem |
| `--gcp-auth` | `GCP_AUTH` | `true` | autentica em registries Google (`gcr.io`/Artifact Registry `*.pkg.dev`) via **GKE Workload Identity** (access token do metadata server) quando nenhum pull secret casa |
| `--azure-auth` | `AZURE_AUTH` | `true` | autentica no Azure Container Registry (`*.azurecr.io`) via **Microsoft Entra Workload ID** (troca federada do AKS, envs `AZURE_*`) quando nenhum pull secret casa |
| `--vex <arquivo\|dir>` | `VEX` | — | carrega documentos OpenVEX/CSAF que marcam CVEs como `not_affected`/`fixed` (repetível; um diretório contribui com seus arquivos diretos); rejeitado com `--in-cluster` |
| `--export-html <arquivo>` | `EXPORT_HTML` | — | escaneia uma vez, exporta o relatório em um único HTML auto-contido e sai |
| `--export-sbom <dir>` | `EXPORT_SBOM` | — | escaneia uma vez, exporta um SBOM syft (syft-json) por imagem no diretório e sai |
| `--export-grype <dir>` | `EXPORT_GRYPE` | — | escaneia uma vez, exporta um relatório grype (JSON) por imagem no diretório e sai |
| `--export <dir>` | `EXPORT` | — | escaneia uma vez, exporta o relatório completo (`scan.html` + `sbom/` + `grype/`) no diretório e sai |

## Construir e rodar

```bash
make build          # binário local
make run            # dev local (usa ~/.kube/config ou KUBECONFIG)
make docker-build   # imagens multi-arch (linux/amd64 + arm64) via GoReleaser, sem push (snapshot)
make deploy         # aplica os manifests (ns artifactor + RBAC + Deployment + Service)
make port-forward   # kubectl port-forward svc/artifactor 8080:8080
make logs           # logs do Pod
```

Depois do port-forward, abra **http://localhost:8080**.

### Exportar o relatório

- **Pela UI**: o botão **Export** no cabeçalho baixa o relatório como um único HTML auto-contido (snapshot dos dados embutido — os filtros funcionam offline, sem o servidor).
- **Pela CLI** (escaneia uma vez e sai):
  - `artifactor --export-html report.html` — só o HTML auto-contido
  - `artifactor --export-sbom sboms/` — um SBOM syft (`syft-json`) por imagem
  - `artifactor --export-grype grype/` — um relatório grype (JSON) por imagem
  - `artifactor --export export/` — os três: `scan.html` + `sbom/` + `grype/`
  - ou `make export` (equivale ao `--export export/`)

### Scan dentro do cluster (`--in-cluster`)

Quando a máquina local não alcança os registries (ou o banco grype), o scan pode rodar **dentro do cluster** com os mesmos parâmetros:

```bash
artifactor scan --in-cluster --export relatorio/ --customer-name acme --grype-db-direct-download
```

Fluxo:
1. O artifactor cria um **pod** `artifactor-scan` no namespace `artifactor` (junto com namespace/SA/RBAC quando ainda não existem) rodando o scan com os mesmos parâmetros — exceto `--export` e `--db-dir`, reescritos para caminhos dentro do pod. Com `--db-ca-cert`, o certificado é copiado para o pod via **ConfigMap** (API do Kubernetes). Em clusters **OpenShift/OKD**, passe também `--openshift` para aplicar o `SecurityContextConstraints` + RBAC que permitem o pod rodar.
2. O pod executa o scan e compacta todo o diretório de `--export` em um **`.tar.gz`** (flag interna `--export-tar`).
3. Os logs do pod (**stdout + stderr**, fundidos pelo runtime) são exibidos no terminal local conforme produzidos (polling de 2s via API do Kubernetes; cada poll relê o log do início e pula as linhas já exibidas pelo número da última linha registrada, então uma conexão caída retoma da última linha sem repetir o log); o processo **baixa o `.tar.gz` via API do Kubernetes** (exec `artifactor cat`) e extrai no diretório local de `--export` (o `.tar.gz` fica em `<dir>.tar.gz`). Com `--open`, o `scan.html` baixado é aberto localmente.
4. No fim, o pod e o ConfigMap da CA são removidos — **perguntando antes** (use `--in-cluster-force` para sobrescrever recursos existentes e remover sem perguntar, ou `--in-cluster-keep` para **manter** os recursos no cluster e imprimir o comando `kubectl` para removê-los manualmente).

A imagem é construída e publicada pelo **GoReleaser** (`.goreleaser.yaml`): binário estático linux/amd64 + arm64 e manifest multi-arch no ghcr.io (o workflow do GitHub Actions roda a cada push no `main` e em tags `v*`). Localmente: `make docker-build` (snapshot, sem push) ou, para publicar, crie uma tag e rode `make docker-push` com login no registry.

Para usar sua própria imagem, ajuste `deploy/deployment.yaml` ou:
```bash
kubectl -n artifactor set image deployment/artifactor scanner=ghcr.io/getupcloud/artifactor:0.0.1
```

## Desenvolver

Para desenvolver, há uma **sessão de desenvolvimento em container**
(`make build-session` / `make start-session`): um ambiente completo que roda
**como o usuário local** (mesmo uid/gid — os arquivos gravados no repo montado
mantêm o dono correto) e **sem dependências do toolchain do host**.

```bash
make build-session   # constrói a imagem artifactor-session a partir do Dockerfile.session
make start-session   # inicia uma sessão DeepSeek Coder com o SESSION.md como contexto inicial
```

A imagem (`Dockerfile.session`) já embarca tudo o que o desenvolvimento precisa:

- Go, make + gcc, git, bash, curl, jq;
- `kubectl` (versão alinhada ao client-go do repo) e o CLI `grype` (mesma versão da lib embutida no `go.mod`);
- python3 + pip e o plugin `security-guidance` (carregado pela sessão via `--plugin-dir`);
- o CLI DeepSeek Code (instalado na imagem, exposto como `deepseek`).

`make start-session` monta o diretório atual em `/workspace`, injeta a
`DEEPSEEK_API_KEY` (lida do 1Password via `op`) e inicia o `deepseek` usando o
`SESSION.md` como bootstrap — que aponta para `AGENTS.md`, `docs/adr/` e
`specs/` como contexto do projeto. O container é descartável (`--rm`): o estado
vive no repo montado, não na imagem.

Variáveis: `SESSION_IMAGE` (nome da imagem), `DEEPSEEK` (comando do CLI) e
`BUILD_SESSION_EXTRA_PARAMS` (parâmetros extras para o `docker build`).

## Publicação no ghcr.io (tokens)

Os workflows autenticam no ghcr.io preferindo o secret **`GHCR_PAT`** (PAT com scope `write:packages`) e usando `GITHUB_TOKEN` como fallback. Se o push falhar com `denied: permission_denied: read_package` usando o `GITHUB_TOKEN`, uma destas opções resolve:

1. **Adicionar o secret `GHCR_PAT`** no repositório (recomendado — mesmo PAT do imagePullSecret `docker-ghcr`, desde que tenha `write:packages`).
2. **Vincular o pacote ao repositório**: GitHub → conta/org `getupcloud` → *Packages* → `artifactor` → *Package settings* → *Manage Actions access* → adicionar o repo com papel *Write*.
3. **Recriar o pacote com Actions**: se o pacote foi criado por push local com outro token, apague-o no UI do ghcr.io e deixe o workflow recriá-lo.
4. Habilitar, na org, *Packages* → permissões de criação/accesso para GitHub Actions.

## Release

O workflow `release` (disparado manualmente na aba **Actions**) lê a variável `VERSION` do Makefile, **falha se a tag `v<VERSION>` já existir** (local ou remoto), cria e publica a tag e roda o GoReleaser: imagens multi-arch no ghcr.io (`:<VERSION>` e `:<sha>` sempre; **`:latest` apenas quando a versão é a mais nova** entre as tags `v*`) + GitHub Release com os binários. Para lançar uma nova versão, edite `VERSION` no Makefile e dispare o workflow.

## RBAC

O scanner usa uma ServiceAccount dedicada com permissões mínimas (ClusterRole):
`pods` (list/get/watch), `replicasets` (list/get — para resolver a cadeia de owners Pod → ReplicaSet → Deployment e exibir o controller de cada imagem), `serviceaccounts` (get) e `secrets` (get) — estes dois últimos apenas para resolver os `imagePullSecrets` referenciados pelos Pods/SAs.

O Helm chart suporta um **modo RBAC namespaced** (`rbac.scope=namespaced`) que elimina o acesso de leitura a todos os secrets do cluster: o ClusterRole mantém apenas `pods`/`replicasets` e o chart renderiza um `Role`+`RoleBinding` por namespace em `rbac.namespaces`, concedendo `get` em `serviceaccounts`/`secrets` **apenas lá** (o deployment também recebe `NAMESPACE=<lista>`, então o discovery coincide com as permissões; `rbac.namespaces` é obrigatório e o render falha se vazio). Isso limita o raio de impacto — um pod do artifactor comprometido só consegue ler os pull secrets dos namespaces listados — ao custo de não escanear (nem ler secrets de) qualquer outro namespace. O `artifactor install` e o `--in-cluster` mantêm o ClusterRole cluster-wide.

## Limitações conhecidas

- Imagens hospedadas em registries sem rota de rede a partir do Pod do scanner ficam com status `error`.
- Os resultados do scan ficam em memória: após um restart a UI/API/`/metrics` ficam vazias até o próximo scan — a menos que `--state-dir` esteja ativo (o deployment instalado usa `/data/state`), que restaura os últimos resultados salvos no startup.
- O primeiro download do banco de vulnerabilidades do grype exige acesso à internet (ou forneça um banco já existente via `--db-dir` + `--db-auto-update=false`). Se não houver banco utilizável e o download falhar, o processo encerra (use `--ignore-grype-db-unavailable` para continuar servindo mesmo assim). O banco tem ~3,5 GiB em disco: no deployment instalado ele vive num emptyDir e é re-baixado a cada restart do pod — persista-o num PVC com `persistence.db` do chart (veja o README do chart) ou aponte `--db-url`/`DB_URL` para um mirror interno em clusters air-gapped.
- Credenciais de `credHelpers`/`credStore` (clientes docker externos) não se aplicam; apenas o conteúdo dos secrets é usado.
