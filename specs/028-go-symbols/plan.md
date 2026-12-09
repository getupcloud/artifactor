# Plan: captura de símbolos de binários Go (issue #30)

## Design

### API do syft/grype (verificado no módulo cache, syft v1.57.2)

- `syft/cataloging.SymbolScope`: `none` (default), `stdlib`,
  `extended-stdlib`, `all`.
- `golang.CatalogerConfig.WithCaptureSymbols(scope)` →
  `pkgcataloging.Config.WithGolangConfig(cfg)` →
  `(*CreateSBOMConfig).WithPackagesConfig(cfg)`.
- O grype CLI liga exatamente isso:
  `cfg.Packages.Golang = cfg.Packages.Golang.WithCaptureSymbols(cataloging.SymbolScopeAll)`
  (`cmd/grype/cli/commands/root.go`), com o comentário de que o syft
  desabilita por padrão e a redução de falsos positivos vale o custo.
- `pkg.ProvideFromReader` **ignora** `SBOMOptions` (só decodifica o SBOM):
  o caminho `--from-sbom` não ganha captura — só o aviso agregado.
- O aviso vem de `warnMissingGoSymbols` em `grype/pkg/provider.go`, emitido
  por `log.Warn` (uma chamada por `pkg.Provide`, sem fields).

### `internal/scanner/scanner.go`

- Novo campo `Options.GoSymbols bool` (comentário: captura símbolos de
  função de binários Go; default true na CLI).
- Helper extraído para testabilidade:

  ```go
  // createSBOMConfig builds the syft SBOM config of one image scan. With
  // GoSymbols, function symbols are captured from Go binaries (pclntab) so
  // grype matches at function granularity instead of module granularity.
  func createSBOMConfig(goSymbols bool) *syft.CreateSBOMConfig {
      cfg := syft.DefaultCreateSBOMConfig()
      if goSymbols {
          cfg = cfg.WithPackagesConfig(cfg.Packages.WithGolangConfig(
              cfg.Packages.Golang.WithCaptureSymbols(cataloging.SymbolScopeAll)))
      }
      return cfg
  }
  ```

- `scanImage` troca `syft.DefaultCreateSBOMConfig()` por
  `createSBOMConfig(s.opts.GoSymbols)`. Import novo:
  `github.com/anchore/syft/syft/cataloging`.
- `scanSBOMFile` permanece com `pkg.ProviderConfig{}`.

### `internal/scanner/grypelog.go` — aviso agregado

- Constante `goSymbolsWarningPrefix = "go binary packages were found but
  none carry function symbols"` + contador atômico de pacote
  `missingGoSymbolsWarnings atomic.Int64`.
- `Warn`/`Warnf` do adapter: se a mensagem formatada começa com o prefixo,
  `missingGoSymbolsWarnings.Add(1)` e retorna (suprime a linha); senão,
  roteia normalmente.
- `takeMissingGoSymbolsWarnings() int64` devolve e zera o contador
  (`Swap(0)`).

### `internal/scanner/scanstats.go`

- `finishScanStats` (roda no fim de `RunOnce` e de `runFromSBOM`): antes do
  log de conclusão, se `n := takeMissingGoSymbolsWarnings(); n > 0` →
  uma linha:

  ```
  WARNING: go binary packages without function symbols in %d image(s)/SBOM(s): go vulnerability matching fell back to module granularity and may report false positives
  ```

### `main.go`

- Flag na raiz do `scan` (junto de `--go-main-module-pseudo-versions`):

  ```go
  goSymbols = fs.Bool("go-symbols", envBool("GO_SYMBOLS", true),
      "capture function symbols from Go binaries (pclntab) so grype matches at function granularity: fewer false positives on Go modules; disable to save scan time and memory")
  ```

- `GoSymbols: *goSymbols` nos dois literais de `scanner.Options`
  (linhas ~333 e ~726).

### Testes

- `grypelog_test.go` (ou novo): adapter conta o aviso exato e suprime a
  linha; mensagens parecidas mas diferentes não contam; `take` zera.
- `scanner` test novo: `createSBOMConfig(true)` →
  `Packages.Golang.CaptureSymbols == cataloging.SymbolScopeAll`;
  `createSBOMConfig(false)` → `SymbolScopeNone` (e demais campos do default
  intactos).
- `integration_test.go`: `TestScanGoSymbolsIntegration` (tag `integration`,
  requer `CIS_TEST_DB_DIR`): escaneia `golang:1.25-alpine` duas vezes
  (`GoSymbols` true/false), loga `status/cves/artifacts/unevaluated` para o
  registro da comparação no PR; assert de que os dois scans completam.

### Docs

- README.md / README-pt.md / README-es.md: linha nova na tabela
  Variables/flags.
- AGENTS.md: seção 5 (referência do CLI) e seção 11 (concluídos) quando
  mergeado.

## Fora de escopo

- Expôr `GO_SYMBOLS`/valor no Helm chart (default `true` já vale para o
  deployment).
- Re-captura de símbolos para `--from-sbom` (impossível sem re-rodar o
  syft).
- Medição automatizada de tempo/pico de memória no CI (a comparação de CVEs
  é registrada manualmente no PR; a flag cobre o custo).

## Testes

- `make test` (unit) e `go vet -tags integration ./...`.
- `CIS_TEST_DB_DIR=/tmp/artifactor-direct-test go test -tags integration
  -run 'TestScanAlpine|TestScanGoSymbols' -v ./internal/scanner`
  (requer banco grype ~3,2GB).
