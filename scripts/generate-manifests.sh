#!/usr/bin/env bash
# Regenerates deploy/*.yaml and deploy/*.yaml.tmpl from the Helm chart
# (the single source of truth; see docs/adr/0006). Run via `make manifests`.
# Requires helm; the output must be committed, and CI fails when it is
# stale (git diff --exit-code -- deploy/).
set -euo pipefail

cd "$(dirname "$0")/.."
CHART=chart/artifactor
RELEASE=artifactor

# extract <template-file> <destination>
# Copies the documents rendered from chart template $1 into deploy/$2,
# joining multiple documents with "---" (the SCC template renders three).
extract() {
  awk -v src="# Source: artifactor/templates/$1" '
    /^---$/ { in_doc = 0; next }
    index($0, src) == 1 { in_doc = 1; if (seen) print "---"; seen = 1; next }
    in_doc { print }
  ' "$TMP" > "deploy/$2"
}

# render <destination> <template> [helm args...]
render() {
  local dest="$1" tpl="$2"
  shift 2
  TMP="$(mktemp)"
  trap 'rm -f "$TMP"' RETURN
  helm template "$RELEASE" "$CHART" -n "$RELEASE" "$@" > "$TMP"
  extract "$tpl" "$dest"
}

# The manifests applied by `artifactor install` (no conditional templates):
# installPlaceholders renders the DB_CA markers of the Deployment,
# createNamespace the Namespace, and imagePullSecret.name the reference to
# artifactor-docker-image-token (created by `install --image-token-env`).
MAIN_ARGS=(--namespace artifactor --set installPlaceholders=true --set createNamespace=true --set imagePullSecret.name=artifactor-docker-image-token)
render namespace.yaml namespace.yaml "${MAIN_ARGS[@]}"
render serviceaccount.yaml serviceaccount.yaml "${MAIN_ARGS[@]}"
render clusterrole.yaml clusterrole.yaml "${MAIN_ARGS[@]}"
render clusterrolebinding.yaml clusterrolebinding.yaml "${MAIN_ARGS[@]}"
render deployment.yaml deployment.yaml "${MAIN_ARGS[@]}"
render service.yaml service.yaml "${MAIN_ARGS[@]}"

# The .yaml.tmpl templates included only when their install flag is given;
# the placeholders are replaced by `artifactor install` at run time.
render dbca.yaml.tmpl configmap-dbca.yaml --namespace artifactor --set dbCaCert=__CA_BUNDLE__
render imagepullsecret.yaml.tmpl secret-imagepull.yaml \
  --namespace artifactor \
  --set imagePullSecret.create=true \
  --set imagePullSecret.name=artifactor-docker-image-token \
  --set imagePullSecret.dockerconfigjsonBase64=__TOKEN_BASE64__
render servicemonitor.yaml.tmpl servicemonitor.yaml \
  --namespace __NAMESPACE__ \
  --set serviceMonitor.enabled=true
render prometheusrule.yaml.tmpl prometheusrule.yaml \
  --namespace artifactor \
  --set serviceMonitor.enabled=true \
  --set prometheusRule.enabled=true \
  --set installPlaceholders=true
render openshift.yaml.tmpl scc.yaml \
  --namespace artifactor \
  --set openshift.enabled=true

echo "deploy/ regenerated from $CHART"
