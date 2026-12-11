# artifactor Helm chart

Helm chart for [artifactor](https://github.com/getupcloud/artifactor): scans
**every container image running in the cluster** for CVEs (syft + grype as
embedded Go libraries) and serves a filterable web UI with Prometheus
metrics.

It installs the same resources as `artifactor install` (namespace-scoped
ServiceAccount/Deployment/Service + cluster-scoped ClusterRole/
ClusterRoleBinding), plus optional ServiceMonitor, PrometheusRule,
OpenShift SCC/RBAC, DB CA ConfigMap and imagePullSecret.

## Install

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace
```

Open the UI:

```sh
kubectl port-forward -n artifactor svc/artifactor 8080:8080
# browse http://127.0.0.1:8080/
```

> **Note**: this chart is the single source of truth for the Kubernetes
> manifests — the `deploy/` directory at the repo root (embedded in the
> `artifactor install` binary) is **generated** from it by
> `make manifests` (see `docs/adr/0006`). Do not edit `deploy/` by hand.

## Configuration

| Value | Default | Description |
|-------|---------|-------------|
| `image.repository` / `image.tag` | `ghcr.io/getupcloud/artifactor` / chart `appVersion` | scanner container image |
| `image.pullPolicy` | `IfNotPresent` | image pull policy |
| `rbac.create` | `true` | render the RBAC objects (ClusterRole/ClusterRoleBinding and per-namespace Roles/RoleBindings; the OpenShift SCC is gated by `openshift.enabled` + `rbac.create`); `false` = none (RBAC pre-provisioned outside the chart) |
| `rbac.scope` | `cluster` | `cluster` = cluster-wide ClusterRole (current behavior; serviceaccounts/secrets readable in every namespace); `namespaced` = ClusterRole keeps only pods/replicasets/jobs and a Role + RoleBinding per namespace in `rbac.namespaces` grants serviceaccounts/secrets there (see "RBAC modes") |
| `rbac.namespaces` | `[]` | namespaces the scanner reads serviceaccounts/secrets from when `rbac.scope=namespaced` (also passed as `NAMESPACE`); required in that mode |
| `customerName` / `clusterName` | `""` | shown as `[customer/cluster]` in logs and report title |
| `scanOnStart` | `true` | runs one scan as soon as the grype DB is ready at startup (the `scanInterval` ticker still applies) |
| `goMainModulePseudoVersions` | `false` | match Go **main modules** with pseudo-versions (`v0.0.0-…`) against advisories: finds CVEs otherwise silently skipped (listed as *not evaluated* per image), at the cost of false positives (VEX can suppress them) |
| `scanInterval` | `0` | seconds between automatic rescans (`0` = no periodic rescans); when `> 0`, the `ArtifactorNoRecentScan` meta-alert fires after 2× this interval without a successful scan |
| `concurrency` | `3` | images scanned in parallel |
| `dbDir` / `historyDir` | `/data/db` / `/data/history` | paths inside the pod (emptyDir `/data`) |
| `resources` | requests `100m`/`256Mi`/`4Gi`, limits `2`/`4Gi`/`12Gi` (cpu/memory/ephemeral-storage) | container resources; the ephemeral-storage request accounts for the emptyDirs in scheduling |
| `podSecurityContext` | `runAsUser`/`runAsGroup`/`fsGroup` `65532`, `runAsNonRoot`, `seccompProfile RuntimeDefault` | pod-level security context (uid/gid 65532 is the image user) |
| `containerSecurityContext` | `allowPrivilegeEscalation`/`readOnlyRootFilesystem` `true`, `capabilities.drop ALL` | container-level security context (read-only root filesystem; writable space lives in the `/data` and `/tmp` emptyDirs) |
| `persistence.data.sizeLimit` | `8Gi` | size limit of the `/data` emptyDir (grype DB ~3.5Gi + scan history) |
| `persistence.tmp.sizeLimit` | `4Gi` | size limit of the `/tmp` emptyDir (image layers and temp files of syft/grype and VEX uploads) |
| `persistence.enabled` | `false` | persist the scan history (`historyDir`) on a PVC so it survives pod replacement (the Deployment switches to `Recreate`); see "Persisting the scan history" |
| `persistence.existingClaim` | `""` | use an existing PVC (must already exist in the release namespace) instead of creating one |
| `persistence.storageClass` | `""` | storage class of the created PVC (empty = the cluster default) |
| `persistence.size` | `1Gi` | requested size of the created PVC |
| `persistence.accessModes` | `[ReadWriteOnce]` | access modes of the created PVC |
| `persistence.db.enabled` | `false` | persist the grype vulnerability DB (`dbDir`) on a PVC so a pod restart reuses it instead of re-downloading ~3.5Gi (the Deployment switches to `Recreate`); see "Persisting the scan history" |
| `persistence.db.existingClaim` | `""` | use an existing PVC for the DB (must already exist in the release namespace) instead of creating one |
| `persistence.db.storageClass` | `""` | storage class of the created DB PVC (empty = the cluster default) |
| `persistence.db.size` | `8Gi` | requested size of the created DB PVC (the hydrated DB is ~3.5Gi) |
| `persistence.db.accessModes` | `[ReadWriteOnce]` | access modes of the created DB PVC |
| `stateDir` | `/data/state` | directory where the scan results are saved after each successful scan and restored at startup (`state.json`); mounted on the history PVC when `persistence.enabled` |
| `leaderElection` | `true` | elect a single scan leader among replicas via a coordination Lease: only the leader runs scans; non-leaders serve the restored state and reject scan triggers |
| `dbUrl` | `""` | base URL of an internal mirror of the grype DB distribution (`latest.json` + archive) for air-gapped clusters; empty = the default anchore endpoint |
| `dbCaCert` | `""` | PEM CA of the grype DB server: creates the ConfigMap, mount and `DB_CA_CERT` |
| `imagePullSecrets` | `[]` | extra `imagePullSecrets` referenced in the pod spec: names of Secrets that already exist in the release namespace (e.g. from External Secrets or Sealed Secrets) — **recommended** over `imagePullSecret.dockerconfigjson`, which stores credentials in plain text in the release values; only used to pull the artifactor image itself |
| `imagePullSecret.create` / `.dockerconfigjson` | `false` / `""` | dockerconfigjson Secret (plain JSON; base64-encoded by the chart) |
| `imagePullSecret.name` / `.dockerconfigjsonBase64` | `""` / `""` | name of the Secret (the Deployment references it even when `create` is `false`) and an already base64-encoded `.dockerconfigjson` payload (overrides `dockerconfigjson`; used by the generated `deploy/` manifests) |
| `installPlaceholders` | `false` | render the hooks used by `artifactor install` (empty `DB_CA_CERT` env + `# DB_CA_*` markers, commented `ArtifactorNoRecentScan` rule); only the generated `deploy/` manifests use it |
| `createNamespace` | `false` | render a Namespace manifest (the generated `deploy/` manifests use it); helm installs use `--create-namespace` instead |
| `openshift.enabled` | `false` | OpenShift SCC + RBAC (requires cluster-admin) |
| `serviceAccount.annotations` | `{}` | annotations added to the ServiceAccount — required by the cloud workload identities (AWS IRSA, GKE, Microsoft Entra); see "Cloud registry authentication" |
| `podLabels` | `{}` | extra labels added to the pod template **in addition to** the selector labels (do not override `app.kubernetes.io/name`/`instance`: the Deployment selector is immutable); AKS Entra Workload ID requires `azure.workload.identity/use: "true"` |
| `podAnnotations` | `{}` | annotations added to the pod template |
| `serviceMonitor.enabled` / `.interval` | `false` / `60s` | Prometheus Operator ServiceMonitor |
| `service.type` / `.annotations` / `.port` / `.metricsPort` | `ClusterIP` / `{}` / `8080` / `9090` | Service options (annotations for load balancer/mesh hints; the ports the Ingress/HTTPRoute target) |
| `ingress.enabled` / `.className` / `.annotations` / `.hosts` / `.tls` | `false` | optional Ingress exposing the UI — **no authentication built in**, see "Exposing the UI" |
| `httpRoute.enabled` / `.parentRefs` / `.hostnames` / `.annotations` | `false` | optional Gateway API HTTPRoute exposing the UI — **no authentication built in**, see "Exposing the UI" |
| `metrics.cveDetail` | `false` | also export the per-CVE series (`artifactor_image_cve` and `artifactor_image_cve_vex_suppressed`) in `/metrics`; off by default — alerts and dashboards only need the aggregated `artifactor_image_vulnerabilities` counts, which have much lower cardinality |
| `prometheusRule.enabled` | `false` | PrometheusRule with CVE alerts (one rule per severity) and self-health meta-alerts (no recent scan, stale DB, registry errors, endpoint down) |
| `prometheusRule.severities` | `[critical, high]` | severities the alerts cover (one rule each) |
| `prometheusRule.fixableOnly` | `false` | restrict the alerts to CVEs with a known fix (`fixed="true"`) |
| `prometheusRule.kevOnly` | `false` | restrict the alerts to CVEs in CISA's Known Exploited Vulnerabilities catalog (`kev="true"`) — only exploited-in-the-wild CVEs fire |
| `prometheusRule.namespaceSelector` | `""` | regexp matched against the workload namespace: only matching namespaces are included in the alerts (empty = all) |
| `prometheusRule.excludeNamespaces` | `""` | regexp of namespaces excluded from the alerts (empty = none) |
| `prometheusRule.for` | `5m` | how long the condition must hold before the alerts fire |
| `prometheusRule.dbStaleAfter` | `259200` | `ArtifactorGrypeDBStale` threshold: alert when the grype DB was built more than this many seconds ago (259200 = 3 days) |
| `prometheusRule.registryErrorRatio` | `0.2` | `ArtifactorRegistryErrors` threshold: alert when a registry's access error ratio (last scan) exceeds this (0..1; 0.2 = 20%) |
| `nameOverride` / `fullnameOverride` | `""` | override generated resource names |

## Storage sizing

The writable space lives in two `emptyDir` volumes, which count as the
node's **ephemeral storage** (everything is lost when the pod dies):

- `/data` — the grype vulnerability DB (~3.5Gi hydrated) plus the scan
  history snapshots; capped by `persistence.data.sizeLimit` (`8Gi`).
- `/tmp` — image layers and temp files during scans (roughly
  `concurrency` × the largest image), plus syft/grype and VEX temp
  files; capped by `persistence.tmp.sizeLimit` (`4Gi`).

The container requests/limits `ephemeral-storage` (`4Gi`/`12Gi` by
default) so the scheduler accounts for the DB and the pod keeps
headroom for parallel scans without filling the node disk (which would
trigger DiskPressure and evictions). Raise the requests/limits or the
sizeLimits for very large images or a higher `concurrency`:

```sh
helm upgrade artifactor ./chart/artifactor -n artifactor \
  --set persistence.data.sizeLimit=16Gi \
  --set persistence.tmp.sizeLimit=8Gi \
  --set resources.requests.ephemeral-storage=8Gi \
  --set resources.limits.ephemeral-storage=24Gi
```

## Persisting the scan history

By default the scan history (`HISTORY_DIR`, `/data/history`) lives on the
`/data` emptyDir: it survives container restarts but **dies with the
pod** (rollouts, node drains, evictions) — so the CVE trend chart rarely
covers more than a few days. Enable `persistence` to keep it on a PVC:

```sh
# let the chart create a PVC for the history
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set persistence.enabled=true

# or reuse a PVC that already exists (e.g. provisioned by an operator)
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set persistence.enabled=true \
  --set persistence.existingClaim=artifactor-history
```

The PVC is mounted **only** at the history directory — the grype
vulnerability DB stays on the `/data` emptyDir unless `persistence.db`
is also enabled. With persistence enabled the Deployment uses
`strategy.type: Recreate`, because a `ReadWriteOnce` volume cannot be
mounted by two pods during a rolling update (upgrades briefly stop the
scanner). The pod writes the history as uid/gid 65532 via the
`podSecurityContext.fsGroup`.

The **grype vulnerability DB** (~3.5 GiB hydrated) can be persisted the
same way, so a pod restart reuses it instead of re-downloading it (the
2h update-check throttle still applies, so a restart only checks for
updates):

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set persistence.db.enabled=true
```

Air-gapped clusters (or fleets behind a caching proxy) can additionally
point the scanner at an **internal mirror** of the DB distribution — an
HTTP server hosting `latest.json` and the archive under the same layout
as `https://grype.anchore.io/databases`:

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set dbUrl=http://grype-mirror.internal/databases
```

`dbUrl` is passed to the pod as `DB_URL` (`--db-url`) and is honored by
both the grype download library and the direct downloader.

## Restart resilience and replicas

The **scan results** are saved to `stateDir` (default `/data/state`) after
every successful scan and restored at startup, so the UI, the API and
`/metrics` serve the last results within seconds of a restart — without
a scan. The restored data is marked "restored" until the next live scan.
The state lives on the `/data` emptyDir (survives container restarts);
with `persistence.enabled` the history PVC is also mounted at `stateDir`,
so the state survives pod replacement too.

The Deployment is **`replicas: 1`** by design: scan results are held in
memory per replica, so two unscaled replicas would scan independently,
serve different data per request and double the alert counts. If you
scale up anyway, keep `leaderElection: true` (the default): each replica
elects a leader via a `coordination.k8s.io` Lease (`artifactor-leader`,
created by the chart's ClusterRole permissions) and **only the leader
runs scans** (manual, `scanInterval` and `scanOnStart`); non-leader
replicas serve the restored state and answer `POST /api/scan` with 503.
If the lease cannot be created (e.g. `rbac.create=false` without the
`leases` permission), the replica degrades to a single leader with a
warning.

Examples:

```sh
# customer/cluster names + service monitor and alerts
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set customerName=acme --set clusterName=prod \
  --set serviceMonitor.enabled=true --set prometheusRule.enabled=true

# CA certificate for the grype DB server
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set-file dbCaCert=db-ca.crt

# private image registry: reference a Secret that already exists
# (recommended — no credentials end up in the release values)
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set imagePullSecrets[0].name=my-registry-secret

# private image registry: let the chart create the Secret from your
# docker config (the credentials are stored in plain text in the release)
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set imagePullSecret.create=true \
  --set-file imagePullSecret.dockerconfigjson=config.json
```

## RBAC modes

The scanner resolves `imagePullSecrets` from Pods and their
ServiceAccounts, which requires `get` on `serviceaccounts` and `secrets`.

- **`rbac.scope: cluster`** (default): the ClusterRole grants those two
  permissions **in every namespace**. Simple, but a compromised
  artifactor pod could read **every secret in the cluster** — security
  reviews often reject tools for this reason.
- **`rbac.scope: namespaced`**: the ClusterRole keeps only `pods`,
  `replicasets` and `jobs` (cluster-wide), and the chart renders a `Role` +
  `RoleBinding` per namespace listed in `rbac.namespaces`, granting
  `serviceaccounts`/`secrets` **only in those namespaces**. The
  deployment also gets `NAMESPACE=<same list>`, so discovery only reads
  the granted namespaces. `rbac.namespaces` is required in this mode
  (rendering fails when empty) and must include every namespace whose
  images you want to scan.

In both modes the ClusterRole also lists `replicasets` (`apps`) and
`jobs` (`batch`) cluster-wide to resolve the pod owner chains
(ReplicaSet → Deployment and Job → CronJob) — pre-provisioned RBAC must
include them.

```sh
# namespaced RBAC: only app1 and app2 pull secrets are readable
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set rbac.scope=namespaced --set 'rbac.namespaces={app1,app2}'

# no RBAC objects at all (RBAC pre-provisioned outside the chart)
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set rbac.create=false
```

The cluster-scoped objects (ClusterRole, ClusterRoleBinding and the
OpenShift SCC) are named `<namespace>-<fullname>`, so releases with the
same name in different namespaces do not collide. When `rbac.create` is
`false`, none of the RBAC objects are rendered.

## Cloud registry authentication

For private registries, artifactor authenticates with the cloud workload
identity of the pod — AWS **IRSA** (ECR), **GKE Workload Identity**
(`gcr.io` / `*.pkg.dev`) and Microsoft **Entra Workload ID** (ACR) — all
enabled by default (`--ecr-auth`, `--gcp-auth`, `--azure-auth`). Each
provider needs its annotations on the ServiceAccount (and, for AKS, a
label on the pod):

**AWS EKS (IRSA)** — annotate the ServiceAccount with the IAM role:

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::<account>:role/<name>'
```

**GKE Workload Identity** — bind the Kubernetes ServiceAccount to the
Google service account:

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'serviceAccount.annotations.iam\.gke\.io/gcp-service-account=<gcp-sa>@<project>.iam.gserviceaccount.com'
```

**AKS Microsoft Entra Workload ID** — annotate the ServiceAccount with
the client ID **and** label the pod (the AKS mutating webhook injects the
`AZURE_*` environment variables automatically when both are present):

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'serviceAccount.annotations.azure\.workload\.identity/client-id=<client-id>' \
  --set 'podLabels.azure\.workload\.identity/use=true'
```

## Exposing the UI

`kubectl port-forward` is the safest way to reach the UI. To expose it
with a stable URL, the chart can create an **Ingress** or a Gateway API
**HTTPRoute** (both target the `http` port, `service.port`):

```sh
# Ingress (networking.k8s.io/v1)
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'ingress.enabled=true' \
  --set 'ingress.hosts[0].host=artifactor.example.com' \
  --set 'ingress.className=nginx' \
  --set 'ingress.tls[0].secretName=artifactor-tls' \
  --set 'ingress.tls[0].hosts[0]=artifactor.example.com'

# Gateway API HTTPRoute
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'httpRoute.enabled=true' \
  --set 'httpRoute.parentRefs[0].name=my-gateway' \
  --set 'httpRoute.hostnames[0]=artifactor.example.com'
```

**WARNING: the artifactor UI and API have NO built-in authentication.**
Anyone who can reach the URL can trigger scans, upload VEX documents and
register clusters (kubeconfig contents never leave the process, but a
reachable endpoint still lets an attacker run scans and manage VEX).
Always put the exposure behind an authenticating proxy — for example
oauth2-proxy in front of ingress-nginx:

```sh
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set 'ingress.enabled=true' \
  --set 'ingress.hosts[0].host=artifactor.example.com' \
  --set 'ingress.annotations.nginx\.ingress\.kubernetes\.io/auth-url=https://oauth2-proxy.example.com/oauth2/auth' \
  --set 'ingress.annotations.nginx\.ingress\.kubernetes\.io/auth-signin=https://oauth2-proxy.example.com/oauth2/start?rd=$scheme://$host$request_uri' \
  --set 'ingress.annotations.nginx\.ingress\.kubernetes\.io/auth-response-headers=X-Auth-Request-Email'
```

The `service.annotations` value covers load balancer and service mesh
requirements that cannot be expressed on the Ingress (e.g. cloud LB
hints).

## Upgrading the chart

```sh
helm upgrade artifactor ./chart/artifactor -n artifactor
```

Upgrading from a chart version that named the cluster-scoped objects
with `fullname` only: the ClusterRole/ClusterRoleBinding/SCC are renamed
to `<namespace>-<fullname>`; Helm removes the old objects and creates
the new ones automatically (no manual action). If `artifactor install`
was used instead of the chart, the old cluster-scoped objects (`name:
artifactor`) are not removed by a later uninstall — delete them manually
after upgrading.

The chart `version`/`appVersion` follow the artifactor release (see
`Makefile` `VERSION`).
