# Spec: seletor de namespaces na UI (limita o scan)

## O quê

A cluster bar do SPA ganha um seletor **Namespace** (ao lado de Cluster e
Context) com os namespaces do cluster selecionado, permitindo escolher **um
ou vários** namespaces (ou "All namespaces"). O scan passa a ser limitado aos
namespaces selecionados — a descoberta só considera pods deles.

A lista `--namespace a,b` da linha de comando (env `NAMESPACE`) **restringe o
seletor**: com a flag setada, o seletor oferece exatamente esses namespaces
(mais "All" = a lista da flag); sem a flag, oferece todos os namespaces do
cluster. A seleção nunca escapa da flag.

## Por quê

Hoje a UI só permite filtrar os resultados por namespace (o filtro de CVEs);
o scan em si sempre percorre o cluster inteiro (ou a lista fixa da flag
`--namespace`). Operar clusters grandes exige limitar o alvo do scan pela UI,
sem reiniciar o processo para trocar a flag — e quem tem vários namespaces
grandes quer escolher o subconjunto a escanear.

## Requisitos

1. Cluster bar: picker "Namespace" após o Context (botão que abre um painel
   com checkboxes), mostrando "All namespaces" ou "N namespaces" (tooltip
   com os nomes). Oculta junto com a barra em snapshot/`--from-sbom`;
   desabilitado durante scan e com histórico carregado (mesmo critério de
   Cluster/Context).
2. A lista de namespaces vem de `GET /api/clusters/namespaces`:
   `{namespaces: [...], selected: [...]}` — os namespaces do cluster
   selecionado, **intersectados** com a flag `--namespace` (flag setada =
   só os da flag, sem consultar o cluster); erro de listagem (RBAC sem
   permissão, cluster inacessível) vira 503 e a UI mantém "All namespaces"
   com hint.
3. `POST /api/clusters/namespace` `{names: [...]}` seleciona o conjunto do
   próximo scan (vazio = todos) e **limpa os resultados atuais** (mesma
   semântica de trocar cluster/context); qualquer nome fora da lista → 400.
4. O scan (`/api/scan`, botão "Scan now", `--scan-interval` e
   `--scan-on-start`) usa os namespaces selecionados; com o conjunto vazio,
   usa a lista da flag (vazia = todos). A validação garante que a seleção
   nunca escapa da flag.
5. Trocar cluster/context **reseta** a seleção de namespaces (pertence ao
   alvo anterior); o SPA recarrega a lista ao trocar cluster/context.
6. RBAC: o ClusterRole do chart (scope `cluster`) ganha `get`/`list` em
   `namespaces` para o seletor listar o cluster; `deploy/` regenerado via
   `make manifests`. No scope `namespaced` o seletor usa a lista da env
   `NAMESPACE` (que o deployment já define) — nenhuma permissão nova.
7. Sem regressão: `--from-sbom`, exports e `--in-cluster` seguem como estão
   (a barra não aparece); o filtro de CVEs "Namespace" continua filtrando
   resultados.

## Critérios de aceite

- Cluster com ns `a`/`b`/`c` sem `--namespace`: o picker lista os três;
  selecionar `a`+`c` e "Scan now" descobre só imagens de `a` e `c`; voltar a
  "All namespaces" escaneia tudo.
- `--namespace a,b`: o picker oferece só `a` e `b` (sem consultar o
  cluster); selecionar `b` limita o scan a `b`; "All" = `a,b`.
- Trocar cluster/context limpa os resultados e reseta o picker para "All
  namespaces".
- Cluster sem permissão de listar namespaces: picker só com "All
  namespaces" + hint de erro, scan funciona normalmente.
- `artifactor install --dump` e `helm template` mostram o novo verb
  `namespaces` no ClusterRole (scope cluster); `make manifests` idempotente.
