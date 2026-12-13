{{/*
Common naming and label helpers.
*/}}
{{- define "cert-manager-webhook-nordname.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cert-manager-webhook-nordname.fullname" -}}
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

{{- define "cert-manager-webhook-nordname.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "cert-manager-webhook-nordname.labels" -}}
helm.sh/chart: {{ include "cert-manager-webhook-nordname.chart" . }}
app.kubernetes.io/name: {{ include "cert-manager-webhook-nordname.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/component: dns01-webhook
app.kubernetes.io/part-of: cert-manager-webhook-nordname
{{- end }}

{{- define "cert-manager-webhook-nordname.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cert-manager-webhook-nordname.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "cert-manager-webhook-nordname.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "cert-manager-webhook-nordname.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "cert-manager-webhook-nordname.tlsSecretName" -}}
{{- default (printf "%s-webhook-tls" (include "cert-manager-webhook-nordname.fullname" .)) .Values.tls.secretName }}
{{- end }}

{{- define "cert-manager-webhook-nordname.rbacName" -}}
{{- printf "%s-%s" (include "cert-manager-webhook-nordname.fullname" .) .Release.Namespace | trunc 63 | trimSuffix "-" }}
{{- end }}
