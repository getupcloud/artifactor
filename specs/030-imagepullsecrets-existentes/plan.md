# Plan: imagePullSecrets existentes no chart (issue #19)

## Design

### `chart/artifactor/values.yaml`

```yaml
# -- Additional imagePullSecrets to reference in the pod spec: names of
# Secrets that already exist in the release namespace (created e.g. by
# External Secrets, Vault or Sealed Secrets). Prefer this over
# imagePullSecret.dockerconfigjson, whose credentials are stored in plain
# text in the release values. Only used to pull the artifactor image
# itself; the scanned images keep using each pod's own imagePullSecrets.
imagePullSecrets: []
```

E o comentário do bloco `imagePullSecret` ganha uma linha apontando
`imagePullSecrets` como alternativa recomendada.

### `chart/artifactor/templates/_helpers.tpl`

```gotemplate
{{/*
artifactor.imagePullSecretNames renders the imagePullSecrets referenced in
the pod spec: the explicitly listed imagePullSecrets plus the one derived
from imagePullSecret (created by the chart or referenced by name),
deduplicated. Empty names are skipped.
*/}}
{{- define "artifactor.imagePullSecretNames" -}}
{{- $names := list -}}
{{- range .Values.imagePullSecrets -}}
{{- if .name -}}
{{- $names = append $names .name -}}
{{- end -}}
{{- end -}}
{{- if or .Values.imagePullSecret.create .Values.imagePullSecret.name -}}
{{- $names = append $names (default (printf "%s-image-token" (include "artifactor.fullname" .)) .Values.imagePullSecret.name) -}}
{{- end -}}
{{- $names | uniq | toYaml -}}
{{- end -}}
```

### `chart/artifactor/templates/deployment.yaml`

Substitui o bloco atual por:

```gotemplate
      {{- $pullSecrets := include "artifactor.imagePullSecretNames" . }}
      {{- if trim $pullSecrets }}
      imagePullSecrets:
        {{- $pullSecrets | nindent 8 }}
      {{- end }}
```

### Geração de `deploy/` (ADR-0006)

A geração passa `imagePullSecret.name=artifactor-docker-image-token` e
`imagePullSecrets` vazio → o deployment gerado continua com uma entrada
`- name: artifactor-docker-image-token` (agora via `toYaml`, mesma
formatação). `install.go` e `install_test.go` intactos; conferir o diff do
`deploy/deployment.yaml` após `make manifests` (esperado: só o bloco
imagePullSecrets reformatado, se algo).

### README do chart

- Tabela de configuração: linha `imagePullSecrets | [] | ...`.
- Exemplo "private image registry": manter o exemplo com
  `imagePullSecret.create` e adicionar o alternativo:

  ```sh
  # reference an existing Secret (recommended: no credentials in values)
  helm install artifactor ./chart/artifactor -n artifactor --create-namespace \
    --set imagePullSecrets[0].name=my-registry-secret
  ```

### AGENTS.md

Seção 2 (descrição do chart): citar `imagePullSecrets` entre os valores.

## Testes

- `helm lint chart/artifactor`.
- Renders manuais: (a) `--set imagePullSecrets[0].name=my-secret` → 1 nome,
  sem Secret; (b) `imagePullSecret.create=true` → Secret + referência;
  (c) ambos → os dois nomes; (d) default → bloco ausente.
- `make manifests` idempotente; `git diff` do `deploy/` revisado.
- `make test` (asserts do `install_test.go` sobre o deployment gerado).

## Fora de escopo

- Gestão/secrets dos scanned images (segue por pod, como hoje).
- Migração automática de `imagePullSecret.dockerconfigjson` para
  `imagePullSecrets`.
