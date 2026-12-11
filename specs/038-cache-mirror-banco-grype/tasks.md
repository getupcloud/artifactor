# Tasks: cache/mirror do banco grype

- [x] `values.yaml`: bloco `persistence.db` + valor `dbUrl`
- [x] `templates/pvc.yaml`: PVC `<fullname>-db` (enabled + existingClaim)
- [x] `templates/deployment.yaml`: strategy Recreate (history OU db), mount
      `db` em dbDir, env `DB_URL`
- [x] Go: `DBOptions.URL`, `directUpdate`/`newCurator` com URL configurável,
      flag `--db-url`/`DB_URL` (server + exports) e repasse `--in-cluster`
- [x] Teste httptest do mirror (`TestDirectUpdateCustomDBURL`)
- [x] Docs: READMEs (flags + Known limitations), README do chart, AGENTS.md
      (2/5), CHANGELOG
- [x] Validação: helm renders (default idêntico, db.enabled, existingClaim,
      dbUrl), make manifests idempotente, helm lint, make vet/test verdes
