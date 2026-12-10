# Plan: Ingress/HTTPRoute opcionais + annotations no Service

## Arquitetura

- `values.yaml`: bloco `service` ganha `annotations`/`port`/`metricsPort`
  (defaults `{}`/`8080`/`9090` = render atual); blocos novos `ingress` e
  `httpRoute` (todos desligados por default).
- `templates/service.yaml`: annotations via `{{- with }}` (vazio = nada
  renderizado, preservando o output atual) e portas via valores.
- `templates/ingress.yaml` (novo): `networking.k8s.io/v1`, condicionado a
  `ingress.enabled`; `ingressClassName` via `with`; `tls` via `toYaml`
  quando não-vazio; rules iterando `ingress.hosts` (objetos
  `{host, path, pathType}` com defaults `/`/`Prefix`); backend aponta para
  `service.port`.
- `templates/httproute.yaml` (novo): `gateway.networking.k8s.io/v1`,
  condicionado a `httpRoute.enabled`; `parentRefs`/`hostnames` via `with`
  (omitidos quando vazios — o schema do Gateway API não os exige); uma
  rule `PathPrefix /` com `backendRefs` para a porta `service.port`.
- `templates/NOTES.txt`: bloco de aviso condicionado a
  `or .Values.ingress.enabled .Values.httpRoute.enabled` — sem autenticação
  embutida, colocar atrás de proxy autenticador.
- `chart/artifactor/README.md`: tabela de configuração + seção "Exposing
  the UI" com exemplo oauth2-proxy (ingress-nginx).
- `deploy/` não muda (defaults idênticos) — validar com `make manifests` +
  `git diff`.

## Riscos

- `parentRefs: []` renderizado vazio poderia falhar em schemas mais rígidos
  do Gateway API → omitir o campo quando vazio (via `with`).
- O render default precisa permanecer byte-idêntico (gate de CI) — usar
  `with`/condicionais em vez de `toYaml` incondicional.
- kubeconform não existe no sandbox → validação via `helm lint` +
  `helm template` + parse YAML (python).
