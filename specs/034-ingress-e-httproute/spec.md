# Spec: Ingress/HTTPRoute opcionais + annotations no Service, com aviso de falta de autenticação (issue #26)

## O quê

O Helm chart ganha formas declaradas de expor a UI além do
`kubectl port-forward`:

1. `service.annotations: {}`, `service.port: 8080`, `service.metricsPort: 9090`
   (as portas hoje hard-coded viram valores; o render default não muda).
2. `ingress.enabled: false` com `className`, `annotations`, `hosts` e `tls`
   — renderiza um Ingress `networking.k8s.io/v1` apontando para a porta
   `http` do Service.
3. `httpRoute.enabled: false` (Gateway API) com `parentRefs`, `hostnames` e
   `annotations` — renderiza um HTTPRoute `gateway.networking.k8s.io/v1`
   apontando para a porta `http` do Service.
4. `NOTES.txt` e o README do chart avisam que a UI/API **não têm
   autenticação embutida** (disparar scans, upload de VEX e cadastro de
   clusters por kubeconfig) e mostram um exemplo de proxy autenticador
   (oauth2-proxy via annotations de ingress-nginx).

## Por quê

`kubectl port-forward` é o único acesso documentado; times que rodam o
artifactor de forma contínua precisam de URL estável (Ingress ou Gateway
API). Como a UI não autentica, a exposição precisa ficar atrás de um proxy
autenticador — e o chart deve dizer isso explicitamente.

## Requisitos

1. `service.annotations`/`service.port`/`service.metricsPort` com defaults
   que **não alteram o render atual** (`helm template` default idêntico;
   `make manifests` idempotente).
2. `ingress.enabled=true` renderiza um Ingress v1 válido: `ingressClassName`
   quando setado, regras de `hosts` (`host`/`path`/`pathType`, defaults
   `/` e `Prefix`), `tls` e backend = Service na porta `service.port`.
3. `httpRoute.enabled=true` renderiza um HTTPRoute v1 válido: `parentRefs`
   (omitido quando vazio), `hostnames` (omitido quando vazio), uma rule
   `PathPrefix /` com backendRef = Service na porta `service.port`.
4. O aviso de "no authentication" aparece no `NOTES.txt` quando
   `ingress.enabled` ou `httpRoute.enabled` (ex.: "put it behind an
   authenticating proxy").
5. README do chart: linhas novas na tabela de configuração + seção
   "Exposing the UI" com o aviso e exemplo oauth2-proxy (annotations).
6. `install`/`deploy/` não mudam (as opções são chart-only; defaults
   desligados).

## Critérios de aceite

- Defaults: `helm template` idêntico ao atual (Service sem annotations,
  portas 8080/9090) e sem Ingress/HTTPRoute; `make manifests` sem diff.
- `--set ingress.enabled=true --set ingress.hosts[0].host=x.example.com`
  renderiza Ingress válido apontando para a porta 8080; com
  `className`/`tls`/`annotations`, tudo renderiza.
- `--set httpRoute.enabled=true --set httpRoute.parentRefs[0].name=gw`
  renderiza HTTPRoute válido apontando para a porta 8080.
- `helm lint` passa; `helm template` com as opções ligadas gera YAML
  parseável (kubeconform onde disponível).
- `NOTES.txt` mostra o aviso só quando uma das opções está ligada.
