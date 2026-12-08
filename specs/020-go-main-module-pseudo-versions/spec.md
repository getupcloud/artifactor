# Spec: módulos principais Go com pseudo-versão — visibilidade + opt-in

## O quê

1. **Visibilidade por padrão**: módulos principais Go (main module do
   binário) cuja versão é uma **pseudo-versão** (`v0.0.0-<data>-<commit>`)
   ou **`(devel)`** passam a ser **marcados como "não avaliados"** em vez
   de sumirem silenciosamente: ficam expostos por imagem em `/api/images`
   e na UI como `unevaluatedPackages: [{name, version, reason}]`, e a
   contagem entra no log de resumo do scan.
2. **Matching opt-in**: flag `--go-main-module-pseudo-versions` (env
   `GO_MAIN_MODULE_PSEUDO_VERSIONS`, default `false`) liga
   `Golang: golang.MatcherConfig{AllowMainModulePseudoVersionComparison: true}`
   no grype — pseudo-versões do main module passam a ser casadas contra
   advisories (encontra CVEs que antes eram puladas, ao custo de falsos
   positivos; o VEX pode suprimir os ruidosos).
3. Sem regressão: com a flag desligada os matches continuam idênticos
   (a config default do golang matcher já era o zero-value, igual ao
   default do grype CLI).

## Por quê

O matcher golang do grype **pula silenciosamente** o main module quando
a versão é pseudo-versão ou `(devel)` (o Go não embute a versão do
módulo principal no binário de forma confiável — golang/go#50603).
Exemplo real: `coredns/coredns:v1.14.6` reporta o main module como
`v0.0.0-20260710050435-424d125775cd`; o artifactor não casa nenhuma CVE
(0 matches) e não há qualquer indicação — enquanto grype com a
comparação ligada acha 17 matches (incl. CVE-2026-82399, corrigida na
1.14.7, e falsos positivos). CVE perdida em silêncio é o pior cenário
para a ferramenta.

## Requisitos

1. `scanner.Options.GoMainModulePseudoVersions bool` (default false);
   `defaultMatchers` recebe o flag e configura o golang matcher.
2. Detecção: pacote `go-module` do SBOM com metadados
   `GolangBinaryBuildinfoEntry.MainModule == pkg.Name` e versão
   pseudo (`v0.0.0-…`) ou `(devel)` — com o flag ligado, apenas
   `(devel)` continua não avaliado (espelha a condição do matcher).
   Helpers `isPseudoVersion`/`isDevelVersion` + `unevaluatedGoMainModules`.
3. `Result.Unevaluated` + `Summary.UnevaluatedPackages`
   (`{name, version, reason}`, `json:"unevaluatedPackages,omitempty"`);
   `/api/images` e os snapshots exportados herdam o campo.
4. Log de resumo: `scanned X: N artifacts, M CVE(s), K package(s) not
   evaluated in …` quando K > 0.
5. SPA: badge por imagem (`K not evaluated`, tooltip com
   nome@versão — motivo) na lista de imagens.
6. Flag CLI/env propagada para: server mode, `runExport` e o pod
   `--in-cluster` (`scanPodArgs`); chart (`goMainModulePseudoVersions`)
   e `deploy/deployment.yaml` (`GO_MAIN_MODULE_PSEUDO_VERSIONS=false`).
7. Docs: tabelas de flags dos READMEs (en/es/pt), README do chart e
   AGENTS.md; teste unitário da detecção de pseudo-versão.

## Critérios de aceite

- Scan default de `coredns/coredns:v1.14.6` lista
  `github.com/coredns/coredns` como não avaliado na API (`/api/images`)
  e na UI.
- Com `--go-main-module-pseudo-versions`, CVE-2026-82399 é reportada
  para a imagem.
- Sem o flag, os matches default continuam iguais (config do golang
  matcher inalterada = zero-value).
- Teste unitário cobre pseudo-versão, `(devel)`, dependências (não
  flaggadas) e o comportamento com o flag ligado/desligado.
