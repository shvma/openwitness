{{- define "openwitness.fullname" -}}
{{- default (printf "ow-%s" .Release.Name) .Values.fullnameOverride -}}
{{- end -}}

{{- define "openwitness.selectorLabels" -}}
app.kubernetes.io/name: openwitness
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "openwitness.labels" -}}
{{ include "openwitness.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}
