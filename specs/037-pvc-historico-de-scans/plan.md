# Plan: PVC opcional para o histórico de scans

## Decisões

- **Chart-only**: nenhuma mudança em Go/`deploy/`/`install` — o histórico
  já é lido do disco a cada request, então montar o volume basta. O
  `install` continua efêmero (comportamento documentado).
- **Volume separado só para o histórico**: o banco grype (~3 GB) é
  re-baixado e fica no emptyDir `/data`; o PVC monta apenas em
  `historyDir` (default `/data/history`, por cima do emptyDir — mount
  aninhado padrão do K8s).
- **`strategy` condicional**: `Recreate` renderizado só com
  `enabled=true`, para o output default do `helm template` continuar
  byte-idêntico ao atual (critério de aceite da issue).
- **Claim name**: `<fullname>` quando o chart cria o PVC; `existingClaim`
  quando informado (o chart não cria PVC nesse caso).

## Mudanças

1. `chart/artifactor/values.yaml`: `persistence.enabled/existingClaim/
   storageClass/size/accessModes` (+ comentários `--`).
2. `chart/artifactor/templates/pvc.yaml` (novo): PVC guardado por
   `enabled && !existingClaim`.
3. `chart/artifactor/templates/deployment.yaml`: bloco `strategy`
   condicional + volume `history` + mount em `historyDir`.
4. `chart/artifactor/README.md`: linhas na tabela de configuração +
   seção "Persisting the scan history".
5. `AGENTS.md` (seções 2/10), `CHANGELOG.md` `[Unreleased]`,
   spec 037.

## Validação

- `helm lint`; `helm template` default == antes (git diff do render);
  renders com `--set persistence.enabled=true` (com e sem
  `existingClaim`/`storageClass`); `make manifests` idempotente;
  `make test`/`make vet` verdes (Go intacto).

## Riscos

- **RWO + rolling update**: dois pods não podem montar o mesmo RWO —
  resolvido com `strategy.type: Recreate` quando habilitado.
- **`historyDir` fora de `/data`**: o mount usa o valor configurado, sem
  restrição — o usuário é responsável pelo path ser gravável (root fs é
  read-only).
