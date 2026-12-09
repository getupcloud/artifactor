# Spec: reduzir CVEs da imagem do artifactor (issue #33)

## O quê

Escaneando a própria imagem (`ghcr.io/getupcloud/artifactor:0.7.1`), o
artifactor reportava **2 críticas e 22 altas** — vindas dos pacotes da base
alpine (zlib/libssl3/libcrypto3) e de módulos Go desatualizados. Um scanner
de segurança com CVEs críticas na própria imagem é difícil de aprovar em
ambientes regulados. O binário é estático (`CGO_ENABLED=0`): não precisa de
OpenSSL nem zlib da imagem base.

1. Trocar a imagem runtime para `gcr.io/distroless/static-debian12:nonroot`
   (uid/gid 65532 — os mesmos que o deployment e o SCC exigem; inclui CA
   certs + tzdata; sem shell, sem gerenciador de pacotes).
2. Subir a toolchain Go para 1.27.4 (corrige CVE-2026-97054 na stdlib
   go1.27.3 do binário atual) e pinar a versão no CI e no container de
   sessão.
3. Adicionar passo no workflow docker-build que escaneia a imagem recém
   buildada com o grype (pinado ao go.mod) e falha em **qualquer crítica** e
   em **alta fixável**.

## Por quê

CVEs de SO numa imagem que só carrega um binário estático são ruído puro
para quem aprova o deployment; os módulos Go vulneráveis geram falsos
positivos nos nossos próprios alertas. Base distroless elimina a classe
inteira (sem pacotes de SO); o gate de CI impede regressões.

## Medições (sandbox, banco grype atual)

- Binário atual (go1.27.3, módulos do HEAD): **3 matches** — 1 médio
  (stdlib, **fix em go1.27.4**), 1 alto + 1 desconhecido em
  `github.com/blakesmith/ar` (**sem fix publicado**; dep. do grype).
- Base candidata `gcr.io/distroless/static-debian12:nonroot`: **0 CVEs**
  (5 artifacts, distro detectada "debian 12.15").
- Pós-mudança esperado: 0 críticas, 0 altas fixáveis (sobra só o
  blakesmith/ar não-fixável).

## Requisitos

1. `Dockerfile`: multi-stage — stage `alpine:3.24` só cria `/data` com
   ownership 65532:65532; stage final `gcr.io/distroless/static-debian12:nonroot`
   copia `/data` (--chown), o binário e mantém `WORKDIR /data`, envs,
   `EXPOSE` e `ENTRYPOINT`. Um `docker run` sem volume continua funcionando.
2. `go.mod`: diretiva `go 1.27.4` (toolchain mínima — a stdlib do binário
   passa a carregar o fix); sandbox/CI baixam a toolchain automaticamente.
3. Workflows: `setup-go` pinado em `1.27.4` (test e docker-build);
   `Dockerfile.session` `golang:1.27.4-alpine`.
4. `docker-build.yaml`: após o goreleaser, instala grype v0.122.1 (pinado
   ao go.mod), `grype db update` e roda `--fail-on critical` +
   `--only-fixed --fail-on high` sobre `ghcr.io/getupcloud/artifactor:<short-sha>`
   (tag publicada em ambos os fluxos).
5. Fluxo `--in-cluster` segue funcionando sem shell: o exec usa
   `["artifactor","cat",<path>]` (sem `/bin/sh`) — verificado no código.
6. AGENTS.md: seção 9 (imagem de produção) e menções da toolchain Go
   (seções 3/4/9).

## Critérios de aceite

- Escanear a imagem nova reporta **0 críticas e 0 altas fixáveis**.
- O deployment, o scan `--in-cluster` e o SCC do OpenShift (uid 65532)
  continuam funcionando (sem shell no pod; exec direto do binário).
- AGENTS.md seção 9 atualizada.

## Riscos

- **Sem shell na imagem**: debug via `kubectl exec ... sh` deixa de existir
  (o `artifactor cat` continua disponível). Documentado no AGENTS.md.
- **Tag distroless se move** (`nonroot` é rolante): builds reproduzíveis
  ficam sujeitos ao cadastro do registry; mitigável com digest pinado no
  futuro.
- **blakesmith/ar sem fix**: permanece 1 alta não-fixável (DoS no parse de
  archives, dependência do próprio grype); não há versão corrigida a subir.
