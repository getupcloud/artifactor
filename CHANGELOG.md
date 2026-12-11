# Changelog

All notable changes to artifactor are documented in this file. Each
release gets a section below; notable features are added to the
[Unreleased] section as they land (cosmetic fixes are not listed).

## [Unreleased]

### Changed

- Default `--db-dir` is now the grype CLI's own database directory
  (`~/.cache/grype/db` on Linux, via the user cache dir), so an existing
  grype database is reused instead of downloaded a second time; the
  deployment and `--in-cluster` keep their explicit `/data/db` paths

### Added

- Persisted scan state (`--state-dir`/`STATE_DIR`, `/data/state` on the
  chart): results, scan stats and VEX uploads are saved atomically after
  each successful scan and restored at startup (marked "restored"), so a
  pod restart serves the last results without a scan; leader election
  via a coordination Lease on installed deployments
  (`--leader-election`/`LEADER_ELECTION`) makes only the leader replica
  scan (#31)

- Chart: optional PVC for the scan history (`persistence.enabled`,
  `existingClaim`, `storageClass`, `size`, `accessModes`), mounted only
  at `historyDir` with `strategy.type: Recreate`, so the history and its
  CVE trend chart survive pod replacement (#3)
- Chart: optional PVC for the grype DB (`persistence.db.*`) so pod
  restarts reuse the ~3.5Gi database instead of re-downloading it, and
  `dbUrl`/`DB_URL` (`--db-url`) pointing at an internal mirror of the DB
  distribution for air-gapped clusters (#32)
- "Affected Resources" dialog and `/api/affected-resources` endpoint: the
  workloads (deployment/statefulset/daemonset/replicaset/job/cronjob)
  affected by the filtered CVEs, deduplicated via the pod owner chain
  (ReplicaSet → Deployment, Job → CronJob resolved at discovery) and each
  listing its CVE IDs; the endpoint URL shows at the top of the dialog;
  each CVE includes CVSS/EPSS/severity-source by default (`detail=0`
  leaves them out), and a dialog checkbox turns the details on in the UI
  (shown in a per-object CVE table with Severity/CVE/CVSS/EPSS/Source
  headers)
- CVSS and severity source per CVE: `cvss` vectors (with NVD fallback)
  and `severitySource` (namespace + derived-from-CVSS flag) in the API,
  CSV and CVE detail view; READMEs document the vendor-severity-first /
  CVSS-fallback rule and the Trivy count divergence (#41)
- Highest CVSS base score column next to EPSS (sortable in the live
  table and snapshot) and a CVSS vector-codes legend dialog in the CVE
  detail
- Namespace picker in the cluster bar: multi-select that limits the
  scan to the chosen namespaces (intersected with `--namespace`;
  reset on cluster/context switch; `namespaces` get/list RBAC)
- SPA auto-reloads (once per tab session) when the backend version
  differs from the embedded one, so an upgrade serves the new UI
- Chart: optional Ingress and Gateway API HTTPRoute to expose the UI,
  Service annotations/ports as values, and a no-authentication warning
  in NOTES/README (issue #26)
- Chart: cluster-scoped resources (ClusterRole/ClusterRoleBinding/SCC)
  named `<namespace>-<fullname>` so same-name releases in different
  namespaces do not collide; `rbac.create=false` renders no RBAC
  (issue #20)
- KEV and EPSS exploit-prioritization data: fields on CVEs, API filters
  (`kev`, `epssMin`) and `epss` sort, CSV columns, KEV badge/EPSS column
  and filters in the SPA, `kev` label on `artifactor_image_vulnerabilities`
  and `prometheusRule.kevOnly` (#29)
- Self-health metrics (`artifactor_scan_runs_total`,
  `artifactor_scan_duration_seconds`, `artifactor_image_scan_errors_total`,
  `artifactor_grype_db_update_failures_total`, build info, Go/process
  collectors) and meta-alerts (`ArtifactorNoRecentScan`,
  `ArtifactorGrypeDBStale`, `ArtifactorRegistryErrors`, `ArtifactorDown`)
- CVE counts per severity/fix/KEV (`artifactor_image_vulnerabilities`)
  with optional per-CVE detail (`--metrics-cve-detail`); VEX-suppressed
  CVEs excluded from the alert series
- Go binary symbol capture for function-level matching (`--go-symbols`);
  unevaluated main-module pseudo-versions surfaced per image
- Distroless static production image (CVE-free base), Go toolchain 1.27.4
  and a grype gate on the published image (#33)
- Helm chart: `imagePullSecrets` referencing existing Secrets,
  namespaced RBAC mode (`rbac.scope=namespaced`), read-only root
  filesystem with emptyDir size limits and ephemeral-storage accounting
- `--scan-on-start` for the first scan as soon as the grype DB is ready
- `deploy/` manifests generated from the Helm chart (single source of
  truth, CI gate) (#25)

## [0.7.1] - 2026-11-26

### Added

- Scan history with CVE trend chart in the SPA
- Helm chart in `chart/artifactor/` with the same resources as `install`

## [0.7.0] - 2026-11-24

### Added

- Affected artifact PURL/locations in CVE details (expansion block,
  CSV columns, grype JSON export)
- Manual vulnerability DB update from the UI (ignores the 2h TTL)

### Changed

- Scan cancellation now tracks a `canceled` status and a `cancelling`
  flag

## [0.6.3] - 2026-11-22

### Added

- CVE pagination and column sorting in the SPA, API and exports
- Dialog with per-image scan errors in the SPA

## [0.6.1] - 2026-11-20

### Added

- `--label-selector` to filter the discovery pods
- `--access-log` for the SPA/API and metrics servers

## [0.6.0] - 2026-11-20

### Added

- VEX document support (`--vex`, OpenVEX/CSAF) with badge and filter in
  the SPA
- GKE Workload Identity (`--gcp-auth`) and Microsoft Entra Workload ID
  (`--azure-auth`) registry authentication

## [0.5.2] - 2026-11-19

### Changed

- READMEs reorganized by language (en/pt/es) with a monitoring guide

## [0.5.1] - 2026-11-19

### Added

- Cluster management in the SPA (add/select/remove clusters from pasted
  kubeconfigs; in memory only)
- Scan cancellation from the web UI
- Auto-open of the SPA in the browser on local scans
- Prometheus metrics export (`--metrics-listen`) with
  namespace/kind/object labels per workload
- Prometheus alert rules for high/critical CVEs
- Status line while the vulnerability DB is updating and backend
  connection error status
- HTTP access log on the SPA, API and metrics servers

## [0.4.7] - 2026-11-17

### Fixed

- In-cluster default image tag left empty by `make bump`

## [0.4.6] - 2026-11-17

### Added

- Startup update check with self-update to the latest GitHub release
- Pod termination reason shown when the in-cluster scan fails

## [0.4.5] - 2026-11-04

### Added

- `--in-cluster-keep` to keep the pod and ConfigMap after the scan

### Fixed

- In-cluster log tail resumed by line number (robust with the
  `[customer/cluster]` prefix)

## [0.4.4] - 2026-11-04

### Added

- `--in-cluster-resources` to override the scan pod requests/limits

## [0.4.3] - 2026-11-03

### Changed

- Dev session image ships ripgrep and the security-guidance plugin

## [0.4.2] - 2026-11-02

### Added

- Dev session container (`make build-session`/`start-session`) and
  standardized agent knowledge files (AGENTS.md, ADRs, specs)

## [0.4.1] - 2026-11-02

### Added

- `[customer/cluster]` prefix on every log line
- Per-registry access error rates in the log, SPA and HTML report

## [0.4.0] - 2026-10-31

### Added

- `scan --in-cluster`: one-shot pod with the same flags, log polling
  and report download via exec
- `--image-pull-policy` for the scan pod
- Repo-relative `file:line` in every log line

## [0.3.0] - 2026-10-30

### Added

- `--grype-db-direct-download` (net/http download of the `.tar.zst`
  database)
- Fail-fast when the grype DB is unavailable and the download fails

## [0.2.4] - 2026-10-30

### Added

- Scan stats in the log and the HTML report
- `install`/`uninstall --dry-run`

### Changed

- Uninstall keeps the namespace

## [0.2.3] - 2026-10-29

### Added

- grype DB download progress and failure logging

## [0.2.2] - 2026-10-29

### Added

- DB CA ConfigMap mounted at `/etc/artifactor/ca`
- Global `--log-level` flag

## [0.2.1] - 2026-10-29

### Added

- `--db-ca-cert` and `--insecure-skip-tls`
- `install --openshift` (SCC + RBAC manifests)
- `install --namespace`, `--customer-name` and `--cluster-name`

## [0.2.0] - 2026-10-29

### Added

- `--from-sbom` (grype-only scan of local SBOMs, no cluster)
- Periodic vulnerability DB refresh
- Chunked export data and SPA loading state

## [0.1.1] - 2026-10-28

### Added

- CSV export and `--open` to open the exported report

## [0.1.0] - 2026-10-27

### Added

- `--customer-name`/`--cluster-name` (report title and log prefix)

## [0.0.10] - 2026-10-27

### Added

- Named vulnerabilities list fetched from GitHub at startup
  (`web/names.json` fallback)
- `make bump` updates VERSION and the deployment image tag

## [0.0.7] - 2026-10-27

### Added

- Named vulnerabilities selector and multiple space-separated CVE IDs
  in the filter

### Changed

- No scan on startup; `--scan-interval` defaults to 0 (on demand)

## [0.0.6] - 2026-10-27

### Added

- OS memory released after each scan and optional SBOM retention
- Memory-release integration test for repeated scans

## [0.0.4] - 2026-10-27

### Changed

- EC2 IMDS fallback disabled in the deployment

## [0.0.3] - 2026-10-27

### Added

- Chips to toggle image list visibility (Scanned/Errors/Scanning)

## [0.0.2] - 2026-10-27

### Added

- `install`/`uninstall` subcommands (`--dump`) and `--image-token-env`
  (imagePullSecret from GH_TOKEN/GITHUB_TOKEN)
- AWS ECR authentication via IRSA when no pull secret matches
- `scan` as the default subcommand

### Changed

- `:latest` image tag only for the newest release

## [0.0.1] - 2026-10-27

Initial release:

- SPA with severity, namespace and fixed-only filters; single-file HTML
  report export; per-image SBOM and grype JSON exports
- Multi-arch Docker image (linux/amd64+arm64) built with GoReleaser,
  pushed to ghcr.io; CI build/push and manual release workflows;
  GHCR auth via GHCR_PAT with GITHUB_TOKEN fallback
