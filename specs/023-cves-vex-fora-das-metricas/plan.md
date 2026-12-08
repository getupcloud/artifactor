# Plan: CVEs suprimidas por VEX fora das métricas e dos alertas (issue #8)

## Design

### `internal/metrics/metrics.go`

- Novo helper `splitVexSuppressed(cves []scanner.CVE) (suppressed,
  ordinary []scanner.CVE)`: particiona por `VexStatus != ""` e
  deduplica **cada partição** com o `dedupeCVEs` existente (uma CVE
  pode ter matches suprimidos e não suprimidos; a que estiver na
  partição normal continua contando para os alertas).
- `render()`: `suppressed, cves := splitVexSuppressed(res.Cves)`; o loop
  de instâncias usa só `cves` (normais); fora do loop, para cada
  suprimida, uma linha
  `artifactor_image_cve_vex_suppressed{image,tag,cve,vex_status} 1`
  (sem labels de workload, por imagem — conforme o issue).
- HELP/TYPE do novo gauge depois da seção de `artifactor_image_cve`;
  linhas ordenadas.

### `internal/metrics/metrics_test.go`

- Novo `TestRenderVexSuppressed`: fixture com 1 CVE comum + 1 com
  `VexStatus: "not_affected"` (+ 1 com `fixed` talvez): `artifactor_image_cve`
  só contém a comum; o gauge contém as suprimidas com o label
  `vex_status` correto.
- Novo `TestRenderVexSuppressedReflectsReprocess`: render inicial sem
  supressão; `store.ReplaceCVEs` (mesma operação que `ReprocessVex` usa)
  com a CVE marcada `VexStatus`; render de novo → a série sumiu de
  `artifactor_image_cve` e apareceu no gauge, sem novo `Put`.
- Testes existentes seguem passando (fixtures sem VexStatus).

### Docs

- READMEs en/es/pt (seção VEX): "CVEs suprimidas por VEX ficam fora das
  métricas `artifactor_image_cve` e dos alertas; continuam visíveis no
  gauge `artifactor_image_cve_vex_suppressed`."
- AGENTS.md: seção 2 (`internal/metrics/`) e seção 11.

## Riscos

- Alertas existentes resolvem sozinhos quando a CVE passa a ser
  suprimida (a série some) — comportamento desejado.
- CVE com matches mistos (um suprimido, outro não) aparece nas duas
  métricas — correto: o match não suprimido ainda é um achado ativo.
- O gauge não tem labels de workload (conforme o issue) — cardinalidade
  menor e suficiente para visibilidade.

## Testes

- `go test -race -count=1 ./internal/metrics/` + suíte completa,
  build e vet.
