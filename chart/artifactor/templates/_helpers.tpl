{{/*
Expand the name of the chart.
*/}}
{{- define "artifactor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name. We truncate at 63 chars because
some Kubernetes name fields are limited to this (while others allow 253); for
consistency we apply it to all resources.
*/}}
{{- define "artifactor.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The chart name and version as used by the chart label.
*/}}
{{- define "artifactor.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "artifactor.labels" -}}
helm.sh/chart: {{ include "artifactor.chart" . }}
{{ include "artifactor.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "artifactor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "artifactor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Name of the cluster-scoped resources (ClusterRole, ClusterRoleBinding,
SCC): cluster-scoped objects live in no namespace, so the release
namespace is folded into the name to keep releases with the same name in
different namespaces from colliding.
*/}}
{{- define "artifactor.clusterScopedName" -}}
{{- $name := printf "%s-%s" .Release.Namespace (include "artifactor.fullname" .) -}}
{{- $name | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{/*
Name of the ServiceAccount used by the Deployment.
*/}}
{{- define "artifactor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- include "artifactor.fullname" . }}
{{- else }}
{{- required "serviceAccount.name is required when serviceAccount.create is false" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
imagePullSecrets referenced in the pod spec: the explicitly listed
imagePullSecrets (existing Secrets) plus the one derived from
imagePullSecret (created by the chart or referenced by name),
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
{{- if $names -}}
{{- $items := list -}}
{{- range $names | uniq -}}
{{- $items = append $items (dict "name" .) -}}
{{- end -}}
{{- $items | toYaml -}}
{{- end -}}
{{- end -}}
