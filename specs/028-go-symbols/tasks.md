# Tasks: captura de símbolos de binários Go (issue #30)

- [x] `specs/028-go-symbols/`: spec.md + plan.md + tasks.md
- [x] Flag `--go-symbols` (env `GO_SYMBOLS`, default `true`) + campo
      `Options.GoSymbols` ligado nos dois pontos do `main.go` (e
      repassado ao pod `--in-cluster`)
- [x] `createSBOMConfig(goSymbols)` com `CaptureSymbols=SymbolScopeAll`
      e uso no `scanImage`
- [x] Aviso agregado: contador atômico no `grypelog.go` + flush em
      `finishScanStats`
- [x] Testes unitários: config liga/desliga a captura; adapter conta e
      suprime o aviso; `take` zera
- [x] Teste de integração `TestScanGoSymbolsIntegration` (comparação
      com/sem símbolos na mesma imagem)
- [x] Docs: tabela de flags nos READMEs (en/pt/es) + AGENTS.md
- [x] Verificação: `make build`, `go vet` (+ integration), `make test`,
      comparação empírica com o banco de integração (122 vs 244 CVEs em
      `golang:1.25-alpine`; números registrados na spec)
