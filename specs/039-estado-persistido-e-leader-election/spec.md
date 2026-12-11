# Spec: persistir resultados entre restarts + leader election (issue #31)

## O quê

1. **Estado persistido**: `--state-dir` (env `STATE_DIR`, vazio = desligado)
   salva o estado do Store — resultados por imagem (instances, CVEs com VEX
   aplicado, artifacts, unevaluated), stats do último scan e docs VEX
   enviados pela UI — num `state.json` versionado, escrito atomicamente
   (temp + rename) após cada scan bem-sucedido. No startup, antes de
   servir, o estado é carregado: a UI, a API e `/metrics` voltam a mostrar
   os últimos resultados na hora, marcados como **restored** (timestamp do
   save; os `scannedAt` originais são mantidos).
2. **Leader election só em instalações** (install/chart, nunca no
   `--in-cluster` nem em execuções locais): flag `--leader-election` (env
   `LEADER_ELECTION`, default `false`; o deployment instalado envia
   `true`) liga o leader election via `Lease` de `coordination.k8s.io`
   (client-go) no namespace do pod. Só o líder dispara scans (botão,
   `--scan-interval` e `--scan-on-start`); réplicas não-líder servem o
   estado restaurado (POST `/api/scan` responde 503). Falha de adquirir o
   lease (ex. RBAC ausente) degrada para "líder único" com warning.
3. **Chart/install**: `stateDir: /data/state` (env `STATE_DIR`) e
   `leaderElection: true` (env `LEADER_ELECTION`); com
   `persistence.enabled`, o PVC do histórico também é montado em
   `stateDir` (o estado sobrevive à troca do pod); ClusterRole ganha
   `leases` get/create/update; `deploy/` regenerado (o `install` herda
   tudo). READMEs documentam o design de réplica única.

## Por quê

Os resultados vivem só em memória: qualquer restart (rollout, drain,
OOM) esvazia a UI/API/`/metrics` até o próximo scan — que pode demorar
horas (sem scan no startup) — e os alertas re-disparam quando os
resultados voltam. Com `replicas` > 1 (scale manual), cada pod escanearia
por conta própria, a UI mostraria dados diferentes por request e as
rules `sum by (...)` dobrariam as contagens — o leader election garante
um único escaneador.

## Requisitos

1. `internal/scanner/state.go`: `stateData{version:1, savedAt, ...}` +
   `stateResult` + `stateVexDoc`; `Store.SaveState(dir)` (no-op com dir
   vazio; escrita atômica) e `Store.LoadState(dir)` (restaura results,
   stats e timestamps; retorna os docs VEX e o `savedAt`; versão
   diferente/malformado → erro, nunca crash).
2. `Scanner.Options.StateDir`: save automático ao fim de `RunOnce` e
   `runFromSBOM` bem-sucedidos (cancelado/erro não salva).
3. `main.go`: flags `--state-dir`/`STATE_DIR` e
   `--leader-election`/`LEADER_ELECTION` (default `false`); load do
   estado no startup (docs VEX restaurados no manager da UI; warning em
   versão antiga/corrompida); `status.restored` no payload.
4. `internal/k8s/leaderelection.go`: `RunLeaderElection` com LeaseLock
   (`artifactor-leader` no ns do pod); callbacks ligam/desligam o flag
   de líder; erro sem ter liderado → fallback líder único com warning.
5. `main.go`/`api`: `runScan` e o startup scan só disparam quando líder
   (o startup espera DB **e** liderança); `api.Options.AmLeader`
   (nil = sempre líder) → `POST /api/scan` responde 503 quando réplica.
6. Chart: `stateDir`/`leaderElection` em values + envs; mount do PVC do
   histórico em `stateDir` com `persistence.enabled`; `leases` no
   ClusterRole; `deploy/` regenerado; README do chart (réplica única,
   estado, LE).
7. SPA: chip "last scan" mostra "· restored" quando `status.restored`.
8. Testes: round-trip save/load, atomicidade, versão antiga e arquivo
   corrompido ignorados com warning; flag/leadearelection sem crash.

## Critérios de aceite

- `kubectl delete pod`: o novo pod serve os resultados anteriores e as
  mesmas séries de `/metrics` em segundos, sem scan.
- Arquivo de versão antiga é ignorado com warning (sem crash).
- Testes unitários de round-trip e escrita atômica verdes.
- READMEs (3 idiomas) e AGENTS.md §3 ("results only in memory")
  atualizados; chart README documenta o design de réplica única e o LE.
