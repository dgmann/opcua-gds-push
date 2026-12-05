{{- define "opcua-gds-push.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "opcua-gds-push.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "opcua-gds-push.labels" -}}
{{ include "opcua-gds-push.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "opcua-gds-push.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "opcua-gds-push.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Seconds as a .NET TimeSpan (d.hh:mm:ss). */}}
{{- define "opcua-gds-push.timespan" -}}
{{- printf "%d.%02d:%02d:%02d" (div . 86400) (mod (div . 3600) 24) (mod (div . 60) 60) (mod . 60) -}}
{{- end -}}
