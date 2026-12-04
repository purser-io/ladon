{{/* Chart name */}}
{{- define "ladon.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Fully qualified app name */}}
{{- define "ladon.fullname" -}}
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

{{- define "ladon.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ladon.labels" -}}
helm.sh/chart: {{ include "ladon.chart" . }}
{{ include "ladon.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ladon.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ladon.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ladon.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ladon.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Name of the Secret holding jwt-secret / admin-password / s3 keys */}}
{{- define "ladon.secretName" -}}
{{- default (include "ladon.fullname" .) .Values.secrets.existingSecret }}
{{- end }}

{{/* Name of the Secret holding custom CA certificates */}}
{{- define "ladon.caSecretName" -}}
{{- default (printf "%s-ca" (include "ladon.fullname" .)) .Values.caCertificates.existingSecret }}
{{- end }}

{{- define "ladon.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* HF_STORAGE_REQUIRE_MOUNT: explicit value, else true for nfs */}}
{{- define "ladon.requireMount" -}}
{{- if not (kindIs "invalid" .Values.storage.requireMount) }}
{{- .Values.storage.requireMount }}
{{- else if eq .Values.storage.backend "nfs" }}
{{- "true" }}
{{- else }}
{{- "false" }}
{{- end }}
{{- end }}
