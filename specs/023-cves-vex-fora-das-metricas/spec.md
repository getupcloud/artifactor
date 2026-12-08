# Spec: CVEs suprimidas por VEX fora das métricas e dos alertas (issue #8)

## O quê

1. CVEs marcadas por um documento VEX (`not_affected`/`fixed`, i.e.
   `VexStatus` não-vazio) **deixam de ser exportadas** em
   `artifactor_image_cve` — deixam de contribuir para os alertas
   `ArtifactorImageCriticalCVEs`/`ArtifactorImageHighCVEs`.
2. Para não perder visibilidade, essas CVEs passam a aparecer no gauge
   separado **`artifactor_image_cve_vex_suppressed{image,tag,cve,vex_status}`**
   (valor 1, uma série por CVE suprimida por imagem).
3. Como as métricas são renderizadas do Store a cada scrape, a
   adição/remoção de VEX pela UI (`Scanner.ReprocessVex` →
   `Store.ReplaceCVEs`) reflete em `/metrics` no próximo scrape, **sem
   rescan**.

## Por quê

O "Hide VEX excluded" esconde as CVEs suprimidas só na UI; elas
continuavam em `artifactor_image_cve`, então os alertas continuavam
disparando para achados que o usuário declarou `not_affected`/`fixed` —
anulando o benefício prático do VEX.

## Requisitos

1. `internal/metrics/metrics.go`: particionar as CVEs por `VexStatus`
   (suprimidas × normais), deduplicar cada partição por CVE id (um
   mesmo CVE pode ter matches suprimidos e não suprimidos) e renderizar
   só as normais em `artifactor_image_cve`; as suprimidas vão para o
   gauge `artifactor_image_cve_vex_suppressed` (labels image/tag/cve/
   vex_status, sem labels de workload) com HELP/TYPE próprios.
2. Testes: um CVE normal + um com `VexStatus: "not_affected"` →
   `artifactor_image_cve` só com o normal e o gauge com o suprimido;
   `Store.ReplaceCVEs` (o que `ReprocessVex` faz) muda a exposition na
   hora.
3. Docs: seção VEX dos READMEs (en/es/pt) e AGENTS.md passam a afirmar
   que CVEs suprimidas ficam fora das métricas/alertas.

## Critérios de aceite

- Teste unitário com um CVE comum e um com `VexStatus: "not_affected"`:
  só o comum aparece em `artifactor_image_cve`.
- Adicionar/remover VEX pela UI (`/api/vex` → `ReprocessVex`) altera
  `/metrics` no próximo scrape, sem rescan.
- Seção VEX dos READMEs diz que CVEs suprimidas são excluídas das
  métricas e dos alertas.
