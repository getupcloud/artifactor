# Tasks: Ingress/HTTPRoute opcionais + annotations no Service

- [x] `values.yaml`: `service.annotations`/`port`/`metricsPort` + blocos
      `ingress` e `httpRoute` (defaults desligados, comentados)
- [x] `templates/service.yaml`: annotations condicionais + portas via valores
- [x] `templates/ingress.yaml` (novo): Ingress v1 com className/hosts/tls
- [x] `templates/httproute.yaml` (novo): HTTPRoute v1 com parentRefs/hostnames
- [x] `templates/NOTES.txt`: aviso de no-authentication quando habilitado
- [x] README do chart: tabela + seção "Exposing the UI" com exemplo oauth2-proxy
- [x] `helm lint` + `helm template` (default e ligados) + parse YAML;
      `make manifests` idempotente (deploy/ sem diff)
- [x] Docs: AGENTS.md, CHANGELOG `[Unreleased]`
