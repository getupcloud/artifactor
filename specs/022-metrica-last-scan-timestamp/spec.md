# Spec: remover `last_scan` das séries + gauge de timestamp (issue #7)

## O quê

1. As métricas `artifactor_image_status` e `artifactor_image_cve`
   **perdem o label `last_scan`** (RFC3339) — o valor muda a cada
   rescan, o que recriava **todas** as séries a cada scan (churn de
   TSDB, quebra de continuidade em `increase()`/`changes()` e alertas
   re-disparando por causa do `by (..., last_scan)`).
2. Nova métrica **`artifactor_image_last_scan_timestamp_seconds{image,tag}`**
   (gauge, Unix seconds) — uma série por imagem **escaneada**; imagens
   nunca escaneadas **não emitem** a série.
3. As PrometheusRules (chart e `deploy/prometheusrule.yaml.tmpl`)
   **removem `last_scan` do `by (...)`** e o description consulta o
   timestamp pela query `artifactor_image_last_scan_timestamp_seconds{image=...,tag=...}`
   (primeiro valor, renderizado com `humanizeTimestamp`).

## Por quê

Com `last_scan` como label, cada rescan encerrava e recriava o conjunto
inteiro de séries (755/755 no repro), causando churn no TSDB, perda de
continuidade e **tempestade de alertas** (os grupos do PrometheusRule
incluíam `last_scan`, então cada rescan resolvia e re-disparava os
alertas para achados inalterados). O timestamp vira um gauge à parte,
que só muda o **valor** — os nomes/labels das séries ficam estáveis
entre scans.

## Requisitos

1. `internal/metrics/metrics.go`: remover o label; renderizar o novo
   gauge (valor = `ScannedAt.Unix()`, omitido quando `ScannedAt == nil`,
   uma série por imagem — não por instância de workload); HELP/TYPE
   próprios; HELP do status atualizado (sem a menção a `last_scan`).
2. Testes: render sem nenhum `last_scan=` na exposition; timestamp
   presente para imagens escaneadas e ausente para as demais; **dois
   scans consecutivos com resultados iguais produzem linhas idênticas
   exceto o valor do timestamp**.
3. `chart/artifactor/templates/prometheusrule.yaml` e
   `deploy/prometheusrule.yaml.tmpl`: `by (image, tag, namespace, kind,
   object)`; description com a query + `humanizeTimestamp`; sem
   referência a `last_scan` (`promtool check rules` passa).
4. Docs: tabelas de métricas dos READMEs (en/es/pt) e AGENTS.md seção 2.

## Critérios de aceite

- Dois scans consecutivos com resultados inalterados → nomes e labels
  de séries idênticos (só o valor do gauge de timestamp muda).
- As regras dos dois arquivos não referenciam mais `last_scan`;
  `promtool check rules` passa.
- Teste unitário garante: nenhum label `last_scan=` na exposition e o
  timestamp metric presente para imagens escaneadas.
- Tabelas de métricas dos três READMEs e AGENTS.md atualizados.
