# Spec: captura de símbolos de binários Go (issue #30)

## O quê

Durante os scans, o grype emite este aviso para quase toda imagem com
binários Go:

```
WARNING: go binary packages were found but none carry function symbols; go
vulnerability matching falls back to module granularity and may report false
positives. ...
```

Sem símbolos de função, um binário Go que depende de um módulo vulnerável é
reportado mesmo quando nunca chama a função vulnerável. Binários Go são uma
fatia grande das imagens do Kubernetes (controllers, operators, o próprio
artifactor), o que infla contagens de CVEs e alertas.

A captura de símbolos já existe no syft (cataloger golang,
`capture-symbols`), mas o default da lib é `none` — o grype CLI liga com
`SymbolScopeAll` nos próprios scans. Vamos fazer o mesmo:

1. Habilitar a captura de símbolos Go no config do cataloger syft passado a
   `pkg.Provide` (o grype então casa em granularidade de função e o aviso
   some).
2. Flag `--go-symbols` (env `GO_SYMBOLS`, default `true`) para desligar se o
   custo de tempo/memória pesar.
3. O aviso restante (binários sem pclntab, ou SBOMs externos sem símbolos)
   passa a ser exibido **uma vez por scan com contagem**, em vez de uma vez
   por imagem.

## Por quê

O casamento em granularidade de módulo produz falsos positivos em cascata:
qualquer binário que *linka* um módulo vulnerável é reportado, mesmo que a
função vulnerável nunca seja chamada. Com os símbolos presentes, o matcher
golang do grype (qualifier `gosymbols`) suprime o match quando os símbolos
vulneráveis não estão no binário. Para um scanner cujo produto são contagens
e alertas de CVE, reduzir falsos positivos de Go melhora diretamente a
confiança dos alertas.

## Requisitos

1. `scanner.Options.GoSymbols bool` + flag `--go-symbols` (env `GO_SYMBOLS`,
   default `true`) no `scan`, ligada nos dois pontos onde o Scanner é
   construído em `main.go`; o caminho `--in-cluster` herda o valor
   (flags são repassadas ao pod; default se reaplica).
2. `scanImage`: quando `GoSymbols` (default), o `syft.CreateSBOMConfig` do
   `pkg.Provide` passa `golang.CatalogerConfig.CaptureSymbols =
   cataloging.SymbolScopeAll` (o mesmo que o grype CLI faz); quando `false`,
   mantém o default do syft (`none`).
3. `--from-sbom` não muda de comportamento (o SBOM vem pronto; o config não
   é usado pelo decode do grype) — o aviso agregado (item 4) cobre esse
   caminho.
4. Aviso agregado: o adapter de log do grype (`grypelog.go`) intercepta a
   mensagem "go binary packages were found but none carry function symbols",
   conta (atômico) e suprime as linhas individuais; no fim do scan
   (`finishScanStats`, comum a `RunOnce` e `runFromSBOM`) uma única linha
   WARNING resume a contagem quando > 0.
5. Testes unitários: o config do SBOM liga/desliga `CaptureSymbols`
   conforme a flag; o adapter conta e suprime o aviso e o `take` zera o
   contador.
6. Teste de integração (tag `integration`): escaneia uma imagem pública com
   binários Go (ex.: `golang:1.25-alpine`) com `GoSymbols` true e false e
   registra as contagens de CVEs para comparação.
7. Docs: tabela de flags do README (en/pt/es) e AGENTS.md seção 5.

## Resultados medidos (teste de integração)

Imagem `golang:1.25-alpine` (linux/amd64, banco grype atual):

|            | CVEs | tempo | heap alloc | SBOM bytes |
|------------|------|-------|------------|------------|
| `--go-symbols=true`  | **122** | 8s | 37 MiB | 2.159.261 |
| `--go-symbols=false` | **244** | 8s | 23 MiB |   221.631 |

Metade dos matches desaparece com a captura (os matches de módulos cujas
funções vulneráveis não estão no binário); custo medido: +14 MiB de heap no
scan, tempo inalterado. Nenhum warning de "function symbols" vazou por
imagem em nenhum dos dois modos (no modo false ele é colapsado na linha
agregada do fim do scan).

## Critérios de aceite

- O aviso do grype não aparece mais por imagem quando `--go-symbols=true`
  (default): aparece no máximo uma linha agregada por scan com a contagem
  dos binários sem símbolos.
- `--go-symbols=false` restaura o comportamento atual (aviso agregado por
  scan com contagem).
- Números de CVEs com/sem a opção na mesma imagem registrados no PR (menos
  matches de módulos Go com símbolos; sem novos falsos negativos cujos
  símbolos vulneráveis estejam presentes).
- Build, `go vet` (com e sem `-tags integration`) e `make test` verdes.

## Riscos

- **Custo de tempo/memória**: extrair símbolos (pclntab) adiciona trabalho
  por binário Go; binários gigantes podem pesar. Mitigado pela flag
  `--go-symbols=false` e pelos limites existentes (`--scan-timeout`,
  `ephemeral-storage`).
- **Aviso suprimido demais**: com a captura ligada, binários realmente sem
  símbolos (ex.: stripados) ainda caem no aviso agregado — continua visível,
  só que resumido.
- **Contador global**: o contador é por processo; `finishScanStats` roda ao
  fim de cada scan, então um scan cancelado logo após o start não vaza
  contagens relevantes (aviso só é emitido após `pkg.Provide` de imagens).
