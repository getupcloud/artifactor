# Build, package and deploy the artifactor.

VERSION    ?= 0.7.1
IMAGE_NAME ?= ghcr.io/getupcloud/artifactor
IMAGE      ?= $(IMAGE_NAME):$(VERSION)
REGISTRY   ?=
NAMESPACE  ?= artifactor
KUBECTL    ?= kubectl
BIN_DIR    ?= ~/bin
BIN        ?= bin/artifactor
SOURCES    := go.mod go.sum *.go $(shell find internal -name '*.go' -type f) $(shell find web -type f)

# IS_LATEST controls the :latest image tag in .goreleaser.yaml. It must
# always be present in the environment when goreleaser runs (its templates
# fail on missing env keys), so default it to "false" for local builds;
# `IS_LATEST=true make docker-build` publishes :latest.
export IS_LATEST ?= false

# DeepSeek Coder sessions (see SESSION.md): the session container runs as
# the local host user; the DeepSeek Code CLI ships inside the image
# (Dockerfile.session), so no host binary mount is needed.
SESSION_IMAGE ?= artifactor-session
DEEPSEEK      ?= deepseek


ifneq ($(REGISTRY),)
FULL_IMAGE := $(REGISTRY)/$(IMAGE)
else
FULL_IMAGE := $(IMAGE)
endif

SHELL := /bin/bash
.ONESHELL:
.PHONY: help build test vet fmt run export bump manifests docker-build docker-push deploy undeploy port-forward logs tidy update-deps clean build-session start-session

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

build: $(BIN) ## Compile the binary locally

$(BIN): $(SOURCES)
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $@ .

test: ## Run unit tests with the race detector (same as CI)
	go test -race -count=1 ./...

vet: ## Run go vet
	go vet ./...

fmt: ## Format the code
	gofmt -w .

run: ## Run locally against your kubeconfig (dev mode)
	go run . scan --db-dir ./grype-db

export: ## Run a scan and export the full report (scan.html + sbom/ + grype/) to ./export/
	rm -rf export && go run . scan --db-dir ./grype-db --export export

bump: gitleaks ## Bump VERSION (Makefile) and the chart version (chart/artifactor); regenerate deploy/ from the chart (requires helm)
	@read -p 'Next version: ' -e -i "$(VERSION)" NEXT_VERSION
	if [ "$(VERSION)" == "$$NEXT_VERSION" ]; then
		echo "Error: same version"
		exit 1
	fi
	sed -i -E 's|^(VERSION[[:space:]]*\?=[[:space:]]*).*|\1'"$$NEXT_VERSION"'|' Makefile
	sed -i -E 's|^(version:[[:space:]]*).*|\1'"$$NEXT_VERSION"'|' chart/artifactor/Chart.yaml
	sed -i -E 's|^(appVersion:[[:space:]]*).*|\1"'"$$NEXT_VERSION"'"|' chart/artifactor/Chart.yaml
	sed -i -E 's|(^[[:space:]]*tag:[[:space:]]*")[^"]*|\1'"$$NEXT_VERSION"'|' chart/artifactor/values.yaml
	$(MAKE) manifests
	git commit -m "Bump version $$NEXT_VERSION" Makefile chart/artifactor/Chart.yaml chart/artifactor/values.yaml deploy/

release: ## Execute github release workflow
	@read -p 'gh workflow run release ? [Y/n]: ' res
	[ -e ~/.config/op/plugins.sh ] && source ~/.config/op/plugins.sh
	[ "$${res,,}" == y -o "$${res}" == '' ] && gh workflow run release || true

gitleaks: ## Avoid secrets to leak
	gitleaks git && gitleaks dir

install: build
	install -m=0766 $(BIN) $(BIN_DIR)/$(notdir $(BIN))

docker-build: ## Build multi-arch container images locally (snapshot, no push; requires goreleaser + buildx)
	goreleaser release --clean --snapshot

docker-push: ## Build and push multi-arch container images with GoReleaser (requires a git tag + registry login)
	goreleaser release --clean

deploy: ## Apply the Kubernetes manifests (namespace, RBAC, deployment, service)
	$(KUBECTL) apply -f deploy/namespace.yaml
	$(KUBECTL) apply -f deploy/serviceaccount.yaml
	$(KUBECTL) apply -f deploy/clusterrole.yaml
	$(KUBECTL) apply -f deploy/clusterrolebinding.yaml
	$(KUBECTL) apply -f deploy/deployment.yaml
	$(KUBECTL) apply -f deploy/service.yaml

undeploy: ## Remove the Kubernetes resources
	$(KUBECTL) delete -f deploy/ --ignore-not-found

port-forward: ## Forward local port 8080 to the service
	$(KUBECTL) port-forward -n $(NAMESPACE) svc/artifactor 8080:8080

logs: ## Follow the scanner pod logs
	$(KUBECTL) logs -n $(NAMESPACE) -l app.kubernetes.io/name=artifactor -f

manifests: ## Regenerate deploy/ manifests from the Helm chart (requires helm)
	./scripts/generate-manifests.sh

tidy: ## Tidy the Go module
	go mod tidy

update-deps: ## Update all Go module dependencies to their latest versions
	go get -u ./...
	go mod tidy

clean: ## Remove local build artifacts
	rm -rf bin

build-session: ## Build the session container (host-user dev environment with SESSION.md as session context)
	docker build -t $(SESSION_IMAGE) $(BUILD_SESSION_EXTRA_PARAMS) \
		--build-arg UID=$$(id -u) --build-arg GID=$$(id -g) \
		-f Dockerfile.session .

start-session: ## Start a DeepSeek Coder session with SESSION.md as the initial context (no memory limit)
	docker run -it --rm \
		--memory 0 --memory-swap -1 \
		-e DEEPSEEK_API_KEY="$$(op item get DEEPSEEK_API_KEY --vault Employee --format json | jq -r '.fields[]|select(.id=="credential").value')" \
		-e NODE_OPTIONS="--max-old-space-size=8192" \
		-u $$(id -u):$$(id -g) \
		-v "$$PWD:/workspace" -w /workspace \
		--name $(SESSION_IMAGE) \
		$(SESSION_IMAGE) $(DEEPSEEK) --plugin-dir /session/plugins/security-guidance --plugin-dir /session/plugins/graphify "Read /workspace/SESSION.md, then /workspace/AGENTS.md, /workspace/docs/adr/ and /workspace/specs/ as the initial session context, then wait for instructions."
