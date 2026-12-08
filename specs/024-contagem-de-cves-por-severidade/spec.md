# Spec: contagem de CVEs por severidade + detail opcional + rules configuráveis (issue #9)

## O quê

1. Nova métrica **`artifactor_image_vulnerabilities{image,tag,namespace,kind,object,severity,fixed}`**
   (gauge): contagem de **CVEs distintas** por severidade e por
   fixabilidade (`fixed="true"` = pelo menos um match da CVE tem
   `FixedIn` não-vazio). Segue as mesmas regras de processamento do
   `artifactor_image_cve`: deduplicação por CVE id (maior severidade
   vence) e **exclusão das CVEs suprimidas por VEX**.
2. As séries por-CVE (`artifactor_image_cve` e
   `artifactor_image_cve_vex_suppressed`) viram **opcionais** via
   `--metrics-cve-detail` / env `METRICS_CVE_DETAIL` (default `true` no
   CLI; `metrics.cveDetail: false` no chart e no deployment do
   `install`) — dashboards e alertas só precisam das contagens, que
   têm cardinalidade baixa.
3. PrometheusRules reescritas sobre a métrica de contagem, com valores
   novos no chart: `prometheusRule.severities` (default
   `[critical, high]` — uma rule por severidade), `fixableOnly`
   (default `false`; `true` restringe aos CVEs com fix,
   `fixed="true"`), `namespaceSelector` (regex de inclusão),
   `excludeNamespaces` (regex de exclusão) e `for` (default `5m`).
   Espelhado em `deploy/prometheusrule.yaml.tmpl` (defaults fixos).

## Por quê

`artifactor_image_cve` gera uma série por CVE × instância de workload:
~750 séries num kind vazio e potencialmente dezenas de milhares em
clusters grandes — enquanto dashboards e alertas só usam contagens. E
os alertas atuais disparam para qualquer imagem com CVE high/critical,
inclusive sem fix disponível, tornando-os ruidosos. A contagem por
severidade/fixed + o detail opcional reduzem a cardinalidade no cenário
instalado e permitem afinar os alertas (severidades, apenas fixáveis,
namespaces).

## Requisitos

1. `internal/metrics/metrics.go`:
   - `New(store, cveDetail)`; com `cveDetail=false`, as seções
     `artifactor_image_cve` e `artifactor_image_cve_vex_suppressed`
     (HELP/TYPE + séries) não são renderizadas.
   - `vulnerabilityCounts(cves)` → buckets `{severity, fixed, count}`:
     por CVE id, severidade = maior entre os matches, `fixed` = OR dos
     matches (`FixedIn` não-vazio em qualquer um), matches com
     `VexStatus` excluídos; valor = nº de CVEs distintas no bucket.
   - Nova seção HELP/TYPE + séries do gauge por instância de workload.
2. `main.go`: flag `--metrics-cve-detail` (env `METRICS_CVE_DETAIL`,
   default `true`) repassada ao handler de métricas (o pod in-cluster e
   os exports não servem métricas — nada a propagar).
3. Chart: `metrics.cveDetail: false` + env `METRICS_CVE_DETAIL`;
   `prometheusRule.{severities,fixableOnly,namespaceSelector,excludeNamespaces,for}`
   e template de rule dinâmico (uma rule por severidade, matchers
   condicionais); `deploy/deployment.yaml` com `METRICS_CVE_DETAIL=false`;
   `deploy/prometheusrule.yaml.tmpl` reescrita sobre a contagem (2
   rules fixas, defaults do chart).
4. Docs: tabelas de métricas e de flags dos READMEs (en/es/pt), README
   do chart (valores novos) e AGENTS.md (seções 2/5/11).

## Critérios de aceite

- Teste unitário dos buckets contra um `Result` fixture: contagens por
  severidade e `fixed` corretas após dedup (mesma CVE com match fix e
  match sem fix → `fixed="true"`) e após filtragem VEX.
- Com `--metrics-cve-detail=false` (handler `New(store, false)`),
  nenhuma série `artifactor_image_cve` (nem `_vex_suppressed`) é
  exportada; a contagem continua presente.
- `helm template --set prometheusRule.enabled=true` gera rules baseadas
  em `artifactor_image_vulnerabilities`; `promtool check rules` passa;
  valores (`severities`, `fixableOnly`, `namespaceSelector`,
  `excludeNamespaces`, `for`) alteram as expressões renderizadas.
- Docs atualizados nos três READMEs, no README do chart e no AGENTS.md.
