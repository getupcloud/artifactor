# Spec: PVC opcional para o histórico de scans (issue #3)

## O quê

O Helm chart ganha persistência opcional para o **histórico de scans**
(`HISTORY_DIR`), hoje no emptyDir `/data` e perdido a cada troca de pod
(rollout, drain, eviction):

1. Bloco `persistence` em `values.yaml`:
   - `enabled: false` (default atual inalterado);
   - `existingClaim: ""` (usa um PVC já existente, sem criar);
   - `storageClass: ""` (classe padrão do cluster quando vazio);
   - `size: 1Gi` e `accessModes: [ReadWriteOnce]`.
2. Com `enabled=true`, o chart cria um PVC (ou referencia o
   `existingClaim`) e o monta **apenas** no diretório do histórico
   (`historyDir`, default `/data/history`) — o banco grype (~3 GB,
   re-baixado mesmo) permanece no emptyDir `/data`.
3. Com `enabled=true`, o Deployment usa `strategy.type: Recreate` — um
   volume RWO não pode ser montado por dois pods durante um rolling
   update.

## Por quê

O gráfico de tendência de CVEs (v0.7.1) depende do histórico; sem
persistência, numa instalação real ele raramente cobre mais que alguns
dias. O histórico é lido do disco a cada request (`internal/api/history.go`),
então **montar o volume basta** — nenhuma mudança de código.

## Requisitos

1. `values.yaml`: chaves novas em `persistence` (junto de
   `data.sizeLimit`/`tmp.sizeLimit`), documentadas com `--`.
2. `templates/pvc.yaml` (novo): PVC `<fullname>` renderizado quando
   `enabled=true` e `existingClaim` vazio, com `accessModes`, `size` e
   `storageClassName` (omitido quando vazio); labels padrão do chart.
3. `templates/deployment.yaml`:
   - `spec.strategy.type: Recreate` **apenas** quando `enabled=true`
     (com `false` o render default fica idêntico ao atual);
   - volume `history` (persistentVolumeClaim, claim =
     `existingClaim` ou `<fullname>`) + mount em `historyDir`, apenas
     quando `enabled=true`.
4. Writable por uid/gid 65532: o `fsGroup: 65532` do
   `podSecurityContext` já cobre (sem mudança).
5. `deploy/` (caminho `install`) **não muda**: os valores fixos da
   geração não habilitam `persistence`; `make manifests` idempotente.
6. Docs: README do chart (tabela + seção sobre persistir o histórico) e
   AGENTS.md (seções 2 e 10); CHANGELOG `[Unreleased]`.

## Critérios de aceite

- `helm template` com defaults: saída **idêntica** à atual.
- `helm template --set persistence.enabled=true`: PVC renderizado, mount
  em `historyDir`, `strategy.type: Recreate`.
- `--set persistence.existingClaim=meu-pvc`: PVC **não** é criado e o
  Deployment referencia `meu-pvc`.
- `helm lint` passa; `make manifests` idempotente (deploy/ sem diff).
- Em kind (storage class `standard`): scan + `kubectl delete pod` →
  `GET /api/history` continua listando o scan.
