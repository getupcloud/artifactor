# Plan: CVSS e origem da severidade nas CVEs (issue #41)

## Arquitetura

### Scanner (`internal/scanner/scanner.go`)

Novos tipos no pacote scanner (serializados como parte do `CVE`):

```go
// CvssEntry é um vetor CVSS com seu score, como armazenado no banco grype.
type CvssEntry struct {
    Source    string  `json:"source,omitempty"`
    Version   string  `json:"version,omitempty"`
    Vector    string  `json:"vector,omitempty"`
    BaseScore float64 `json:"baseScore,omitempty"`
}

// SeveritySource identifica o namespace grype que forneceu a severidade e se
// ela foi derivada de um score CVSS.
type SeveritySource struct {
    Namespace string `json:"namespace,omitempty"`
    FromCVSS  bool   `json:"fromCvss,omitempty"`
}
```

Campos novos no `CVE` (append, sem alterar os existentes):

```go
Cvss           []CvssEntry     `json:"cvss,omitempty"`
SeveritySource *SeveritySource `json:"severitySource,omitempty"`
```

`cveFromMatch` passa a receber um lookup de metadata (com cache por
`id|namespace`) para consultar os registros relacionados:

```go
type vulnMetadataLookup func(ref vulnerability.Reference) *vulnerability.Metadata
```

- `matchCVEs` constrói o closure sobre `provider.VulnerabilityMetadata`
  (interface pública do grype, já disponível); `applyVex` e `ReprocessVex`
  repassam o lookup. `applyVex` muda a assinatura (callers internos).

### Derivação do `severitySource`

O grype DB v6 guarda, por registro, uma lista de severidades ordenada por
rank: string do vendor (`SeveritySchemeCHMLN`) e/ou `SeveritySchemeCVSS`.
`extractSeverities` (lib) pega a primeira e, se for CVSS, interpreta o score
(`interpretCVSS`) — é o fallback que a issue descreve. O `Metadata` do match
traz o resultado (`Severity`) e todos os CVSS (`Cvss`), mas não o scheme.

Regras:

1. `md == nil` ou severidade `unknown` → sem `severitySource`.
2. **Match normalizado** (grype `NormalizeByCVE`: o ID casado não era CVE e
   virou a CVE do registro NVD relacionado — detectável porque nenhum ref de
   `RelatedVulnerabilities` tem o ID atual): o registro da CVE é `nvd:cpe`,
   cujas severidades são só CVSS → `fromCvss = len(md.Cvss) > 0`,
   namespace = `md.Namespace`.
3. **Match não normalizado**: ground truth pelo handle
   `m.Vulnerability.Internal.(*v6.VulnerabilityHandle)` — `fromCvss =
   BlobValue.Severities[0].Scheme == v6.SeveritySchemeCVSS`. Fallback (sem
   handle, ex. fixtures de teste): `fromCvss = strings.HasPrefix(namespace,
   "nvd:") && len(md.Cvss) > 0` (registros NVD só carregam CVSS).
4. Namespace = `md.Namespace` (fallback `m.Vulnerability.Namespace`).

Import de `github.com/anchore/grype/grype/db/v6`: mesmo módulo, API
exportada, sem dependência nova.

### Lista de CVSS

- `md.Cvss` → `[]CvssEntry` (source/version/vector/`Metrics.BaseScore`).
- Quando vazio: consulta (via lookup) os refs de
  `RelatedVulnerabilities` com ID diferente do ID do match, deduplicados por
  `id|namespace`, e anexa o `Cvss` do primeiro registro com CVSS — cobre o
  caso "registro primário sem CVSS" (ex. distro CVE sem vetores: o ref
  `nvd:cpe` com o mesmo ID fornece o CVSS do NVD).
- A severidade exibida não muda — o campo só documenta.

### API (`internal/api/server.go`)

- `/api/cves`, `/api/cves-page` e `/api/export` já embutem `scanner.CVE` via
  `cveOut` — nada a fazer além do scanner.
- CSV (`csvColumns` + `writeCVEsCSV`): append de três colunas no fim:
  `CVSS` (entradas `source vX.Y VECTOR=score` separadas por `; `),
  `Severity Source` (namespace) e `Severity From CVSS` (`true`/`false`).
  Colunas existentes intocadas.

### UI (`web/index.html`)

- Expansão da linha (SPA e snapshot usam o mesmo código): bloco `CVSS` com
  uma linha por entrada (`source · CVSS vX.Y · base score` + vetor) e bloco
  `SEVERITY SOURCE` (`namespace`, com "derived from CVSS score" quando
  `fromCvss`).
- CSV offline do snapshot (`downloadCSVClient`): mesmas três colunas
  append-only, no mesmo formato.

### Docs

- README.md (en), README-pt.md, README-es.md: seção curta "How severity is
  chosen" — vendor severity primeiro, fallback CVSS (NVD); nota de por que
  contagens divergem do Trivy (severidade de módulos Go vem do CVSS do NVD;
  Trivy marca UNKNOWN).
- AGENTS.md: campos novos do CVE/API/CSV.
- CHANGELOG.md `[Unreleased]`.

## Mudanças por arquivo

- `internal/scanner/scanner.go` — tipos, `cveFromMatch`, `applyVex`,
  `matchCVEs`, `ReprocessVex`.
- `internal/scanner/cve_test.go` — fixtures com/sem CVSS; match
  normalizado; distro com severity de vendor.
- `internal/api/server.go` — colunas CSV.
- `internal/api/server_test.go` — header CSV e valores novos.
- `web/index.html` — bloco de expansão + CSV offline.
- READMEs (3), AGENTS.md, CHANGELOG.md.

## Riscos

- Dependência do campo `Internal` (`any`) do grype: type assertion defensiva
  com fallback por namespace — fixtures e providers não-v6 continuam
  funcionando.
- Normalização por CVE inverte ID/namespace do match: a detecção "nenhum ref
  relacionado tem o ID atual" cobre o caso; matches mergeados mantêm os refs
  dos dois lados.
- Lookup de NVD relacionado só ocorre quando o registro primário não tem
  CVSS (raro) e tem cache por ref dentro do scan.

## Fora de escopo

- Novos labels de métricas (issue #9).
- Mudança da severidade exibida.
