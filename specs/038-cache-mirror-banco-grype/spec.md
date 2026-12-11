# Spec: cache/mirror do banco grype (issue #32)

## O quê

Evitar o re-download do banco grype (~3,4 GiB) a cada restart do pod e
suportar clusters air-gapped, com duas opções:

1. **Cache persistente (chart)**: `persistence.db.enabled` monta `/data/db`
   num PVC (novo ou `persistence.db.existingClaim`); com a janela de 2h do
   update check já existente, um restart reusa o banco e só faz o check.
2. **Mirror interno (CLI + chart)**: `--db-url` (env `DB_URL`) troca a URL
   base da distribuição do banco (`latest.json` + archive) — vale para o
   download direto (`--grype-db-direct-download`), para o curator da lib,
   para os exports one-shot e é repassada ao pod `--in-cluster`; o chart
   ganha o valor `dbUrl` → env `DB_URL`.

## Por quê

O banco vive no emptyDir `/data`: todo restart baixa e descompacta ~3,4 GiB
(~75 s no kind; muito pior em links lentos/limitados, carga no servidor
upstream) e clusters air-gapped não conseguem baixar nada. O downloader
direto já parseia `latest.json` — só falta a URL base configurável e o
volume.

## Requisitos

1. `values.yaml`: bloco `persistence.db` (enabled/existingClaim/
   storageClass/size=8Gi/accessModes) + valor `dbUrl: ""`.
2. `templates/pvc.yaml`: segundo PVC `<fullname>-db` quando
   `persistence.db.enabled` e sem `existingClaim`.
3. `templates/deployment.yaml`: strategy `Recreate` quando
   `persistence.enabled` **ou** `persistence.db.enabled`; volume/mount `db`
   em `dbDir` (claim = existingClaim ou `<fullname>-db`); env `DB_URL`
   quando `dbUrl` não-vazio.
4. Go: `scanner.DBOptions.URL`; `directUpdate` e `newCurator` usam a URL
   quando setada (default = endpoint anchore); flag `--db-url`/`DB_URL` no
   `scan` (server + exports) e repasse ao pod `--in-cluster`
   (`inClusterOpts.DBURL` → `scanPodArgs`).
5. Testes: `directUpdate` com `httptest` servindo `latest.json` num path
   customizado (listing e archive resolvidos a partir da URL do mirror).
6. Docs: README "Known limitations" + README do chart (tabela e seção com
   o tamanho de disco necessário) + AGENTS.md (2/5/6) + CHANGELOG.

## Critérios de aceite

- `persistence.db.enabled=true`: `helm template` renderiza o PVC
  `<fullname>-db`, mount em `/data/db` e strategy Recreate; com
  `existingClaim` não cria PVC; defaults continuam com render idêntico.
- `--db-url http://mirror/grype/v6`: o listing e o archive são baixados do
  mirror (teste httptest); sem a flag, o endpoint anchore (inalterado).
- O chart expõe `dbUrl` como `DB_URL` e os READMEs documentam o
  dimensionamento (~3,5 GiB) e o fluxo air-gapped.
- `make manifests` idempotente; `helm lint`; `make vet`/`make test` verdes.
