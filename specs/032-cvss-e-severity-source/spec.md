# Spec: CVSS e origem da severidade nas CVEs (issue #41)

## O quê e por quê

A mesma CVE pode receber severidades muito diferentes de scanners diferentes
(Trivy, Harbor, scanners de registry), e o artifactor não dá ao usuário
nenhuma forma de ver **por quê** — o registro da CVE tem severidade e URL de
`dataSource`, mas nenhum CVSS score/vector e nenhuma indicação de onde a
severidade veio.

O artifactor (via grype) usa a severidade do vendor quando existe e cai para o
score CVSS (NVD) quando não — o caso típico dos módulos Go, cujos advisories
não trazem severidade de vendor. Essa escolha é a mais útil para imagens Go,
mas gera divergência visível: "5 critical" no artifactor vs "0 critical" no
Trivy, sem nada para explicar ou auditar o número.

## Requisitos

- Cada CVE passa a expor:
  - **`cvss`** — lista de `{source, version, vector, baseScore}` a partir do
    `Metadata.Cvss` do registro casado; quando o registro primário não tem
    CVSS, inclui também o CVSS do registro NVD relacionado.
  - **`severitySource`** — o namespace grype de onde a severidade veio (ex.
    `github:language:go`, `nvd:cpe`, `debian:distro:debian:12`) e se ela foi
    **derivada de um score CVSS**.
- Os dois campos aparecem no detalhe da CVE na UI, em `/api/cves`,
  `/api/cves-page` (via CVE), `/api/cves.csv`, no CSV offline do snapshot e em
  `/api/export` (o HTML exportado reusa a SPA).
- **Sem novos labels de métricas** (cardinalidade — issue #9); API e UI são
  suficientes.
- A severidade exibida **não muda** — o campo apenas documenta a origem.

## Critérios de aceite

1. CVE de stdlib Go sem severidade de vendor: a API mostra o score/vector
   CVSS usado e um `severitySource` que torna o fallback visível
   (`nvd:cpe`, `fromCvss: true`).
2. CVE de pacote Debian/Alpine: `severitySource.namespace` é o namespace da
   distro (ex. `debian:distro:debian:12`), `fromCvss: false`.
3. CSV e export incluem as colunas novas; as colunas existentes não mudam
   (somente append).
4. Teste unitário de `cveFromMatch` com um match fixture com metadata CVSS e
   um sem.
5. READMEs (en/pt/es) e AGENTS.md atualizados, com a regra de escolha da
   severidade (vendor primeiro, fallback CVSS) e nota curta sobre a
   divergência com o Trivy.
