# Tasks: persistir resultados + leader election

- [x] `internal/scanner/state.go`: stateData versionado + SaveState atômico
      + LoadState (restaura results/stats/timestamps/VEX)
- [x] `Scanner.Options.StateDir` + save ao fim de RunOnce/runFromSBOM
- [x] `internal/k8s/leaderelection.go`: LeaseLock + preflight de RBAC
- [x] `api`: `Restored` no status, `AmLeader` → 503 no /api/scan não-líder
- [x] `main.go`: flags `--state-dir`/`--leader-election`, load do estado +
      VEX no startup, LE só em modo in-cluster, gates de scan
- [x] Chart: stateDir/leaderElection + envs, PVC do histórico em stateDir,
      leases no ClusterRole, deploy/ regenerado, README do chart
- [x] SPA: "· restored" no chip do último scan
- [x] Testes: round-trip, atomicidade, versão antiga, malformado
- [x] Docs: READMEs (flags + limitações), AGENTS.md (2/3/5/11), CHANGELOG
- [x] gofmt/vet (com integration)/make test/helm lint/node --check verdes
