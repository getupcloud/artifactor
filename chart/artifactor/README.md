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

## Configuration

| Value | Default | Description |
|-------|---------|-------------|
| `image.repository` / `image.tag` | `ghcr.io/getupcloud/artifactor` / chart `appVersion` | scanner container image |
| `image.pullPolicy` | `IfNotPresent` | image pull policy |
| `customerName` / `clusterName` | `""` | shown as `[customer/cluster]` in logs and report title |
| `scanOnStart` | `true` | runs one scan as soon as the grype DB is ready at startup (the `scanInterval` ticker still applies) |
| `goMainModulePseudoVersions` | `false` | match Go **main modules** with pseudo-versions (`v0.0.0-…`) against advisories: finds CVEs otherwise silently skipped (listed as *not evaluated* per image), at the cost of false positives (VEX can suppress them) |
| `scanInterval` | `0` | seconds between automatic rescans (`0` = no periodic rescans) |
| `concurrency` | `3` | images scanned in parallel |
| `dbDir` / `historyDir` | `/data/db` / `/data/history` | paths inside the pod (emptyDir `/data`) |
| `resources` | requests `100m`/`256Mi`/`4Gi`, limits `2`/`4Gi`/`12Gi` (cpu/memory/ephemeral-storage) | container resources; the ephemeral-storage request accounts for the emptyDirs in scheduling |
| `podSecurityContext` | `runAsUser`/`runAsGroup`/`fsGroup` `65532`, `runAsNonRoot`, `seccompProfile RuntimeDefault` | pod-level security context (uid/gid 65532 is the image user) |
| `containerSecurityContext` | `allowPrivilegeEscalation`/`readOnlyRootFilesystem` `true`, `capabilities.drop ALL` | container-level security context (read-only root filesystem; writable space lives in the `/data` and `/tmp` emptyDirs) |
| `persistence.data.sizeLimit` | `8Gi` | size limit of the `/data` emptyDir (grype DB ~3.5Gi + scan history) |
| `persistence.tmp.sizeLimit` | `4Gi` | size limit of the `/tmp` emptyDir (image layers and temp files of syft/grype and VEX uploads) |
| `dbCaCert` | `""` | PEM CA of the grype DB server: creates the ConfigMap, mount and `DB_CA_CERT` |
| `imagePullSecret.create` / `.dockerconfigjson` | `false` / `""` | dockerconfigjson Secret (plain JSON; base64-encoded by the chart) |
| `openshift.enabled` | `false` | OpenShift SCC + RBAC (requires cluster-admin) |
| `serviceMonitor.enabled` / `.interval` | `false` / `60s` | Prometheus Operator ServiceMonitor |
| `prometheusRule.enabled` | `false` | PrometheusRule with high/critical CVE alerts |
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

Examples:

```sh
# customer/cluster names + service monitor and alerts
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set customerName=acme --set clusterName=prod \
  --set serviceMonitor.enabled=true --set prometheusRule.enabled=true

# CA certificate for the grype DB server
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set-file dbCaCert=db-ca.crt

# private image registry
helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
  --set imagePullSecret.create=true \
  --set-file imagePullSecret.dockerconfigjson=config.json
```

## Upgrading the chart

```sh
helm upgrade artifactor ./chart/artifactor -n artifactor
```

The chart `version`/`appVersion` follow the artifactor release (see
`Makefile` `VERSION`).
