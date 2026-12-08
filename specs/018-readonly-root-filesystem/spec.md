# Spec: root filesystem read-only + runAsGroup no chart/deployment/pod

## O quê

1. O container do artifactor passa a rodar com o **root filesystem
   read-only** (`containerSecurityContext.readOnlyRootFilesystem: true`) e
   com **`runAsGroup: 65532`** no `podSecurityContext` — no Helm chart, no
   manifest do `install` (`deploy/deployment.yaml`) e no pod one-shot do
   `scan --in-cluster` (`in_cluster.go`).
2. Como o uid 65532 não grava em `/` e o único espaço gravável fora de
   `/data` é `/tmp`, um **emptyDir é montado em `/tmp`** (com `sizeLimit`,
   coordenado com o issue #14) nos três lugares, junto com a env
   `TMPDIR=/tmp`.
3. O SCC do OpenShift (chart e `deploy/openshift.yaml.tmpl`) passa a
   exigir `readOnlyRootFilesystem: true` (ambos os pods que o usam ganham
   o emptyDir de `/tmp`, então continuam compatíveis).

## Por quê

Scanners de segurança apontam findings nos manifests (Trivy **KSV-0014**
root filesystem gravável, **KSV-0021** GID ≤ 10000; Kubescape **C-0017**
immutable filesystem, **C-0013**/**C-0211** falta de group ID). O container
já roda como uid 65532 não-root com capabilities dropadas; o root
filesystem não precisa ser gravável — o banco, o histórico e o report
vivem no emptyDir `/data` e os arquivos temporários (camadas de imagem do
syft, staging do curator da lib grype, temp files dos uploads VEX) vão
para `os.TempDir()` → `/tmp`.

## Requisitos

1. `chart/artifactor/values.yaml`:
   - `podSecurityContext.runAsGroup: 65532` (gid primário do usuário
     `scanner` da imagem);
   - `containerSecurityContext.readOnlyRootFilesystem: true`;
   - novo `persistence.tmp.sizeLimit: "4Gi"` (default do #14; o
     `ephemeral-storage` request/limit e o `sizeLimit` do `/data` ficam no
     #14).
2. `chart/artifactor/templates/deployment.yaml`: volume `tmp` (emptyDir
   com `sizeLimit`) + mount em `/tmp` + env `TMPDIR=/tmp`.
3. `chart/artifactor/templates/scc.yaml`: `readOnlyRootFilesystem: true`
   (+ descrição na annotation).
4. `deploy/deployment.yaml`: mesmas mudanças com valores fixos
   (`runAsGroup: 65532`, `readOnlyRootFilesystem: true`, emptyDir `/tmp`
   `sizeLimit: 4Gi`, `TMPDIR=/tmp`), preservando os markers
   `DB_CA_MOUNT_PLACEHOLDER`/`DB_CA_VOLUME_PLACEHOLDER` do `install.go`.
5. `deploy/openshift.yaml.tmpl`: `readOnlyRootFilesystem: true` (+
   descrição).
6. `in_cluster.go` (`buildScanPod`): `RunAsGroup: 65532` no
   `PodSecurityContext`, `ReadOnlyRootFilesystem: true` no container,
   volume `tmp` emptyDir 4Gi + mount `/tmp`, env `TMPDIR=/tmp` (o
   `--export /data/report` e o tar já ficam no emptyDir `/data`).
7. Docs: `chart/artifactor/README.md` (novos valores), AGENTS.md.

## Critérios de aceite

- `helm template` renderiza `readOnlyRootFilesystem: true`,
  `runAsGroup: 65532` e o volume/mount de `/tmp` com `sizeLimit`
  sobrescrevível.
- `trivy config` sobre o chart renderizado não reporta mais KSV-0014 nem
  KSV-0021.
- Em kind, com o root filesystem read-only: scan completo, update do DB
  via `POST /api/db/update`, upload VEX via `/api/vex` e save de
  histórico funcionam.
- `scan --in-cluster` com `--export` para `/data/report` continua
  funcionando.
- `artifactor install --dump` mostra as mesmas mudanças no deployment.
