# Plan: root filesystem read-only + runAsGroup no chart/deployment/pod

## Design

### O que escreve onde (análise do runtime no pod)

- `DB_DIR=/data/db` (download direto + hydrater no próprio db dir) e
  `HISTORY_DIR=/data/history` → emptyDir `/data` ✓
- `--in-cluster`: `--export /data/report` + `.tar.gz` → emptyDir `/data` ✓
- Uploads VEX (`internal/vex/manager.go` — `os.MkdirTemp("", …)`) e
  camadas/staging das libs syft/grype → `os.TempDir()` → `/tmp` →
  precisa de volume gravável
- Self-update não roda no pod (pula com `KUBERNETES_SERVICE_HOST`/`--hold`)

Logo, com `readOnlyRootFilesystem: true` basta montar um emptyDir em
`/tmp` (e exportar `TMPDIR=/tmp` de forma explícita, alinhado ao #14).

### `chart/artifactor/values.yaml`

- `podSecurityContext.runAsGroup: 65532`.
- `containerSecurityContext.readOnlyRootFilesystem: true`.
- `persistence.tmp.sizeLimit: "4Gi"` (novo bloco `persistence`; o #14
  adiciona `persistence.data.sizeLimit` + `ephemeral-storage`).

### `chart/artifactor/templates/deployment.yaml`

- Env `TMPDIR` com valor `/tmp`.
- `volumeMounts`: `- name: tmp`, `mountPath: /tmp`.
- `volumes`: `- name: tmp`, `emptyDir: { sizeLimit: {{ .Values.persistence.tmp.sizeLimit }} }`.

### `chart/artifactor/templates/scc.yaml` e `deploy/openshift.yaml.tmpl`

- `readOnlyRootFilesystem: true`; atualizar `kubernetes.io/description`
  mencionando o root read-only (o SCC não tem campo `runAsGroup` — o
  gid continua garantido por `fsGroup`/`supplementalGroups` MustRunAs
  65532).

### `deploy/deployment.yaml`

- `securityContext` do pod: `runAsGroup: 65532`.
- `securityContext` do container: `readOnlyRootFilesystem: true`.
- Env `TMPDIR=/tmp`; mount + volume `tmp` (emptyDir `sizeLimit: 4Gi`)
  sem tocar nos markers `# DB_CA_MOUNT_PLACEHOLDER` /
  `# DB_CA_VOLUME_PLACEHOLDER`.

### `in_cluster.go` (`buildScanPod`)

- `PodSecurityContext.RunAsGroup: int64Ptr(65532)`.
- Container `SecurityContext.ReadOnlyRootFilesystem: boolPtr(true)`.
- Volume `tmp` (`EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: …4Gi}`)
  + mount `/tmp` + env `TMPDIR=/tmp` no `scanPodArgs` (não — env vai no
  container do pod, junto com os mounts).

### Docs

- `chart/artifactor/README.md`: linha da tabela com
  `podSecurityContext`/`containerSecurityContext`/`persistence.tmp.sizeLimit`.
- AGENTS.md: seção 2 (chart) e 11 (concluídos).

## Riscos

- Alguma lib escrever temp fora de `/tmp`/`TMPDIR`: o smoke no kind
  (DB update, VEX upload, history, scan) revela; syft/grype usam
  `os.TempDir`.
- `sizeLimit: 4Gi` do `/tmp` pode ser pequeno para camadas de imagens
  muito grandes com `concurrency: 3` — sobrescrevível via values; o
  dimensionamento fino fica no #14.
- SCC com `readOnlyRootFilesystem: true` obriga os dois pods a
  cumprirem — ambos ganham o emptyDir de `/tmp` nesta spec.

## Testes

- Sem testes Go novos (mudanças de manifest/valores); `make build`,
  `go vet ./...`, `go vet -tags integration ./...`, `make test`.
- Smoke: `helm template` (render + sizeLimit sobrescrito), `trivy config`
  no chart renderizado (sem KSV-0014/KSV-0021), kind com scan completo +
  `POST /api/db/update` + upload VEX + history save, `--in-cluster` com
  `--export`.
