# Tasks: PVC opcional para o histórico de scans

- [x] `values.yaml`: bloco `persistence` (enabled/existingClaim/
      storageClass/size/accessModes) com comentários
- [x] `templates/pvc.yaml` (novo): PVC condicionado a enabled +
      existingClaim vazio
- [x] `templates/deployment.yaml`: strategy Recreate condicional + volume
      `history` + mount em historyDir
- [x] README do chart: tabela + seção de persistência do histórico
- [x] AGENTS.md (2/10) + CHANGELOG `[Unreleased]`
- [x] Validação: helm lint, template default idêntico, renders com
      enabled/existingClaim, make manifests idempotente, make test/vet
