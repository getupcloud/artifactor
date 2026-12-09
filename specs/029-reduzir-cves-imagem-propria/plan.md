# Plan: reduzir CVEs da imagem do artifactor (issue #33)

## Design

### Dockerfile (produção)

```dockerfile
# syntax=docker/dockerfile:1

# Runtime image only: ... (comentário atualizado)
FROM alpine:3.24 AS data
RUN mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=data --chown=65532:65532 /data /data
WORKDIR /data
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/artifactor /usr/local/bin/artifactor
ENV DB_DIR=/data/db \
    PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/artifactor", "scan"]
```

- O stage `data` existe só para criar `/data` writable para o uid 65532
  (o `docker run` sem volume continua funcionando; no K8s o emptyDir é
  montado por cima com fsGroup 65532 — nada muda).
- distroless static inclui CA certs + tzdata + `/tmp` (1777); sem shell e
  sem apk. uid/gid `nonroot` = 65532 — igual ao `runAsUser`/`runAsGroup`
  do deployment/chart e do SCC do OpenShift.

### Toolchain Go 1.27.4

- `go.mod`: `go 1.27.4` (toolchain mínima; quem buildar com Go mais novo
  ou com auto-switch já ganha o fix da stdlib).
- `.github/workflows/test.yaml` e `docker-build.yaml`:
  `go-version: "1.27.4"` (setup-go).
- `Dockerfile.session`: `FROM golang:1.27.4-alpine` (mantém o container de
  sessão alinhado ao CI).

### Gate de CVEs no docker-build.yaml

Após os dois passos do goreleaser:

```yaml
- name: Set up grype (pinned to go.mod)
  run: |
    curl -fsSL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
      | sh -s -- -b /usr/local/bin v0.122.1

- name: Scan the built image
  run: |
    grype db update
    grype "ghcr.io/getupcloud/artifactor:${GITHUB_SHA::7}" --fail-on critical
    grype "ghcr.io/getupcloud/artifactor:${GITHUB_SHA::7}" --only-fixed --fail-on high
```

- `:${GITHUB_SHA::7}` é a tag `ShortCommit` publicada tanto no fluxo de
  tag quanto no snapshot.
- Duas rodadas sobre o mesmo DB: qualquer crítica falha; alta fixável
  falha; alta não-fixável (blakesmith/ar) passa.
- Custo: `grype db update` (~1GB) por execução — o workflow roda só em
  dispatch/tags, aceitável.

### Verificações de compatibilidade

- `--in-cluster`: o download do relatório usa exec
  `["artifactor","cat",<path>]` (`internal/k8s/podops.go:243`) — sem
  `/bin/sh`; o pod in-cluster usa a imagem do deployment, então a imagem
  nova precisa ter `cat` (tem: é o mesmo binário).
- Probes HTTP, VEX temp files em `/tmp` (emptyDir), `HISTORY_DIR`
  `/data/history` (emptyDir): nada usa shell ou apk em runtime.

### Docs

- AGENTS.md: seção 3 (toolchain ≥ 1.27.4), seção 4 (sessão
  golang:1.27.4-alpine), seção 9 (imagem de produção distroless, sem
  shell, /data pre-criado), seção 11 (concluídos).

## Testes

- `go build`/`go vet`/`make test` com a toolchain 1.27.4 (auto-switch).
- Medição: SBOM do binário novo (go1.27.4) escaneado com o banco →
  esperado 2 matches restantes (blakesmith/ar), 0 críticas, 0 fixáveis.
- Base distroless escaneada: 0 CVEs (já medido).
- O gate do grype roda no CI (não reproduzível no sandbox sem docker).

## Fora de escopo

- Pinar o digest da imagem base (registrar como ideia futura).
- Remover a dependência transitiva blakesmith/ar (sem fix publicado).
- Reduzir a toolchain mínima do go.mod (1.27.4 vira o piso).
