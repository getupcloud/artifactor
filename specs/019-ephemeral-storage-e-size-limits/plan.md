# Plan: ephemeral-storage + sizeLimit dos emptyDirs (issue #14)

## Design

### Dimensionamento (defaults)

- `/data`: banco grype ~3,5 GiB hidratado + histórico de scans → emptyDir
  `sizeLimit: 8Gi` (teto; não pré-aloca).
- `/tmp`: camadas de imagem do syft + temp files → `sizeLimit: 4Gi`
  (já entregue no #18).
- `ephemeral-storage` do container: request `4Gi` (cobre o banco),
  limit `12Gi` (banco + pico de scans paralelos, sem eviction imediata).
- Documentar no README do chart: "banco + concurrency × maior imagem".

### `chart/artifactor/values.yaml`

- `resources.requests`/`limits` ganham `ephemeral-storage: 4Gi`/`12Gi`
  (o `toYaml .Values.resources` do template já as repassa).
- `persistence.data.sizeLimit: "8Gi"` (bloco `persistence` criado no
  #18 ganha o irmão `data`).

### `chart/artifactor/templates/deployment.yaml`

- `volumes[data].emptyDir` vira `sizeLimit: {{ .Values.persistence.data.sizeLimit }}`.

### `deploy/deployment.yaml`

- `resources`: `ephemeral-storage: 4Gi` (requests) e `12Gi` (limits).
- `volumes[data].emptyDir`: `sizeLimit: 8Gi`.

### `in_cluster.go`

- `podResources` (defaults "the same values as the artifactor deployment
  manifest"): requests/limits ganham `ephemeral-storage` 4Gi/12Gi.
- `buildScanPod`: o emptyDir `data` ganha `SizeLimit` 8Gi (o `tmp` já
  tem 4Gi do #18).
- `--in-cluster-resources` continua aceitando só memory/cpu (fora do
  escopo; o request/limit default de ephemeral-storage vale para todos
  os pods).

### Docs

- `chart/artifactor/README.md`: tabela (recursos com ephemeral-storage,
  `persistence.data.sizeLimit`) + parágrafo de dimensionamento.
- AGENTS.md: seção 2 (chart — sizes), 7 (pod in-cluster), 11
  (concluídos).

## Riscos

- `sizeLimit` de emptyDir é hard limit: se o banco crescer acima de 8Gi
  o pod é despejado com `Evicted` — 8Gi dá folga sobre os ~3,5 GiB
  atuais e é sobrescrevível.
- Request de ephemeral-storage 4Gi pode impedir scheduling em nós
  apertados (comportamento desejado: evita DiskPressure); sobrescrevível
  via `resources`.

## Testes

- Sem testes Go novos; `make build`, `go vet ./...`,
  `go vet -tags integration ./...`, `make test`.
- Smoke: `install --dump` (defaults no deployment),
  `helm template`/kind/trivy ficam para ambiente com as ferramentas.
