# Tasks: reduzir CVEs da imagem do artifactor (issue #33)

- [x] `specs/029-reduzir-cves-imagem-propria/`: spec.md + plan.md + tasks.md
- [x] Dockerfile: base distroless static-debian12 nonroot + stage para
      `/data` (uid 65532)
- [x] go.mod `go 1.27.4`; setup-go pinado em 1.27.4 nos workflows;
      `Dockerfile.session` golang:1.27.4-alpine
- [x] docker-build.yaml: gate grype (pinado v0.122.1) — falha em
      crítica ou alta fixável na imagem publicada
- [x] AGENTS.md: seções 3/4/9/11 (imagem distroless, toolchain, sessão)
- [x] Verificação: build/vet/test com toolchain 1.27.4; SBOM do binário
      novo escaneado (0 críticas, 0 fixáveis); base distroless 0 CVEs
