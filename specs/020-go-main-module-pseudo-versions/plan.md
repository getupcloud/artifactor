# Plan: módulos principais Go com pseudo-versão — visibilidade + opt-in

## Design

### `internal/scanner/scanner.go`

- `UnevaluatedPackage{Name, Version, Reason string}`.
- `Result.Unevaluated []UnevaluatedPackage` (interno);
  `Summary.UnevaluatedPackages []UnevaluatedPackage`
  (`json:"unevaluatedPackages,omitempty"`) copiado em `summary()` — o
  `/api/images` (que devolve `[]Summary`) e os snapshots exportados
  (`Images: []scanner.Summary`) herdam o campo sem mudanças na API.
- `Options.GoMainModulePseudoVersions bool`; `defaultMatchers(allow bool)`
  passa `Golang: golang.MatcherConfig{AllowMainModulePseudoVersionComparison: allow}`
  (import `grype/matcher/golang`). O zero-value atual já era o default
  do grype CLI — com o flag off nada muda nos matches.
- Helpers (condição espelhando o matcher do grype):
  - `isPseudoVersion(v)`: prefixo `v0.0.0-`;
  - `isDevelVersion(v)`: prefixo `(devel)`;
  - `unevaluatedGoMainModules(s sbom.SBOM, allowPseudo bool)`:
    itera `s.Artifacts.Packages.Sorted()`; pacote `go-module` com
    metadata `GolangBinaryBuildinfoEntry.MainModule == p.Name` e
    (`isPseudoVersion && !allowPseudo` ou `isDevelVersion`) → entrada
    com reason "main module with pseudo-version (not matched)" /
    "main module built from source (\"(devel)\", not matched)".
- `scanImage` e `scanSBOMFile`: `result.Unevaluated = unevaluatedGoMainModules(*sbo, s.opts.GoMainModulePseudoVersions)`.
- Logs de resumo (RunOnce/runFromSBOM): sufixo
  `, K package(s) not evaluated` quando `len(result.Unevaluated) > 0`.

### `main.go`

- Flag `--go-main-module-pseudo-versions` (env
  `GO_MAIN_MODULE_PSEUDO_VERSIONS`, default false) no FlagSet do `scan`.
- Repasse: `scanner.Options` (server + `runExport` — novo parâmetro
  posicional, como os demais) e `inClusterOpts` + `scanPodArgs`
  (`--go-main-module-pseudo-versions=<bool>` no pod).

### Chart / deploy / pod

- `chart/artifactor/values.yaml`: `goMainModulePseudoVersions: false`
  (com comentário do trade-off de falsos positivos).
- `chart/artifactor/templates/deployment.yaml`: env
  `GO_MAIN_MODULE_PSEUDO_VERSIONS` (quote do valor).
- `deploy/deployment.yaml`: env fixa `"false"`.
- Chart README: linha na tabela.

### SPA (`web/index.html`)

- `renderImageList`: para imagens `scanned` com
  `img.unevaluatedPackages.length > 0`, badge
  `<span class="count uneval" title="name@version — reason (um por linha)">K not evaluated</span>`
  ao lado do contador de CVEs + CSS `.uneval` (cor de aviso).

### Docs

- READMEs en/es/pt: linha na tabela de flags (coluna env/default/
  descrição com o trade-off e a menção ao VEX).
- AGENTS.md: seções 2 (API `unevaluatedPackages`), 5 (flag) e 11.

## Riscos

- A detecção depende da metadata `MainModule` no SBOM do syft — os
  mesmos dados que o matcher do grype usa para pular o pacote, então a
  visibilidade cobre exatamente os pacotes pulados.
- Falsos positivos com a flag ligada são esperados (documentado); VEX
  mitiga.
- Imagens com muitos binários Go (ex. multi-binary) podem listar vários
  main modules — a lista é pequena (um por binário).

## Testes

- `internal/scanner/unevaluated_test.go` (novo): `isPseudoVersion`/
  `isDevelVersion`; `unevaluatedGoMainModules` com SBOM sintético
  (`sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(...)}}`):
  main module pseudo-versão (flag off → listado; on → não), `(devel)`
  (sempre listado), dependência com pseudo-versão (nunca), pacote não-Go
  (nunca), main module com versão semântica (nunca).
- `internal/api/server_test.go`: fixture com `Result.Unevaluated` →
  `/api/images` traz `unevaluatedPackages`.
- Build/vet/test + smoke manual da UI (badge/tooltip) no ambiente com
  imagens reais.
