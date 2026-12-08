# Plan: remover `last_scan` das séries + gauge de timestamp (issue #7)

## Design

### `internal/metrics/metrics.go`

- `render()`: remover `lastScan` e o label `{"last_scan", lastScan}` das
  duas métricas; coletar uma linha por imagem escaneada:
  `formatSampleValue("artifactor_image_last_scan_timestamp_seconds",
  [{image, tag}], strconv.FormatInt(res.ScannedAt.Unix(), 10))`
  quando `res.ScannedAt != nil` (fora do loop de instâncias — a série é
  por imagem).
- `formatSample` vira wrapper de `formatSampleValue(name, labels, "1")`
  (só o valor muda; labels continuam ordenados).
- HELP/TYPE do novo gauge antes das linhas de timestamp; HELP do status
  sem a frase do `last_scan`.

### `internal/metrics/metrics_test.go`

- `TestRender`: saída esperada sem `last_scan` + linhas
  `artifactor_image_last_scan_timestamp_seconds{image=...,tag=...} <unix>`
  (unix computado via `scannedAt.Unix()`), só para as 2 imagens
  escaneadas (a `img@sha256:deadbeef` queued não emite).
- `TestRenderDeduplicatesCVEs`: `line()` sem `last_scan`.
- Novo `TestRenderStableAcrossRescans`: dois `Put` com `ScannedAt`
  diferentes e mesmos CVEs → linhas idênticas exceto as do gauge de
  timestamp (cujo valor muda).

### Regras (chart + deploy)

- `expr`: `sum by (image, tag, namespace, kind, object) (...)`.
- `description`:
  `Last scan: {{ with query (printf "artifactor_image_last_scan_timestamp_seconds{image=\"%s\",tag=\"%s\"}" $labels.image $labels.tag) }}{{ with index . 0 }}{{ . | value | humanizeTimestamp }}{{ end }}{{ end }}.`
- No chart, o bloco continua dentro de `{{ `...` }}` literal (passa
  intacto para o YAML da rule).

### Docs

- READMEs en/es/pt: linhas das duas métricas sem `last_scan` + nova
  linha do gauge.
- AGENTS.md seção 2: atualizar o parágrafo de `internal/metrics/`.

## Riscos

- Alertas existentes (em Prometheus) perderão o label `last_scan` na
  próxima avaliação — o `by` das regras acompanha, então não há série
  órfã; consumidores externos que usem `last_scan` precisam migrar para
  o gauge.
- O gauge omite imagens nunca escaneadas (sem série = "never"); o
  description da rule consulta a query, e só alerta quem tem CVEs (i.e.
  foi escaneado), então sempre há valor.

## Testes

- `go test -race -count=1 ./internal/metrics/`.
- `promtool check rules` sobre o chart renderizado e o .tmpl (baixar o
  promtool no sandbox se possível; senão revisão manual + anotação no
  tasks.md).
- Build/vet/test completos.
