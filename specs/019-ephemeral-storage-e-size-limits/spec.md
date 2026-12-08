# Spec: ephemeral-storage + sizeLimit dos emptyDirs (issue #14)

## O quê

1. O pod passa a declarar **`ephemeral-storage`** em requests/limits
   (default `4Gi`/`12Gi`) — o banco grype (~3,5 GiB hidratado) vive no
   emptyDir `/data`, que é armazenamento efêmero do nó, e sem o request o
   scheduler não contabiliza esse consumo.
2. O emptyDir `/data` ganha **`sizeLimit`** (default `8Gi`), evitando que
   um pod com histórico de scans cresça sem limite e esgote o disco do
   nó.
3. Tudo sobrescrevível: `resources` (incl. `ephemeral-storage`) e
   `persistence.data.sizeLimit`/`persistence.tmp.sizeLimit` no chart; o
   manifest do `install` espelha os defaults.

(O emptyDir `/tmp` com `sizeLimit` 4Gi + `TMPDIR=/tmp` já foi entregue
no issue #18 — esta spec cobre o restante do #14.)

## Por quê

O banco grype consome ~3,4 GiB em `/data`, mas o scheduler não sabe
disso: sem request de `ephemeral-storage`, o pod pode ser agendado num
nó sem espaço e, com `concurrency: 3`, imagens grandes ou scans
paralelos podem encher o disco do nó (as camadas vão para `/tmp`) e
causar DiskPressure — chegando a despejar pods de terceiros. O
`sizeLimit` do emptyDir garante o teto; o request garante a reserva.

## Requisitos

1. `chart/artifactor/values.yaml`:
   - `resources.requests.ephemeral-storage: 4Gi`,
     `resources.limits.ephemeral-storage: 12Gi`;
   - `persistence.data.sizeLimit: "8Gi"` (novo, ao lado do
     `persistence.tmp.sizeLimit` do #18).
2. `chart/artifactor/templates/deployment.yaml`: `emptyDir` do `data`
   com `sizeLimit: {{ .Values.persistence.data.sizeLimit }}`.
3. `deploy/deployment.yaml`: `ephemeral-storage` 4Gi/12Gi em requests/
   limits e `sizeLimit: 8Gi` no emptyDir `data`.
4. `in_cluster.go`: `podResources` (defaults do pod one-shot, que
   espelham o deployment) ganha `ephemeral-storage` 4Gi/12Gi; o emptyDir
   `data` do pod ganha `sizeLimit: 8Gi`.
5. Docs: `chart/artifactor/README.md` explica o dimensionamento
   (banco ~3,5 GiB + histórico no `/data`; camadas =
   concurrency × maior imagem no `/tmp`; como sobrescrever) e lista os
   novos valores; AGENTS.md seções 2/7/11.

## Critérios de aceite

- `helm template` renderiza `sizeLimit` nos DOIS emptyDirs e
  `ephemeral-storage` em requests/limits; todos os valores
  sobrescrevíveis via `--set`.
- Em kind, um scan completo com os defaults conclui sem eviction do
  pod.
- `artifactor install --dump` mostra os mesmos defaults no deployment.
- README do chart explica o dimensionamento; AGENTS.md menciona `/tmp`
  e os novos limites.
