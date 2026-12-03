{{- define "spectra.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "spectra.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "spectra.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "spectra.labels" -}}
app.kubernetes.io/name: {{ include "spectra.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
