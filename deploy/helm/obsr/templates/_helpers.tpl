{{- define "obsr.fullname" -}}
{{- $name := default .Release.Name .Values.fullnameOverride -}}
{{- if regexMatch "^[a-z][a-z0-9-]*$" $name -}}
{{- $name -}}
{{- else -}}
{{- printf "obsr-%s-%s" ($name | replace "." "-") (sha256sum $name | trunc 8) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "obsr.suffixedName" -}}
{{- $name := printf "%s-%s" (include "obsr.fullname" .root) .suffix -}}
{{- $maxLength := int (default 63 .maxLength) -}}
{{- if gt (len $name) $maxLength -}}
{{- printf "%s-%s" ($name | trunc (int (sub $maxLength 9)) | trimSuffix "-") (sha256sum $name | trunc 8) -}}
{{- else -}}
{{- $name -}}
{{- end -}}
{{- end -}}

{{- define "obsr.componentName" -}}
{{- if eq .component "serviceRunner" -}}service-runner
{{- else if eq .component "podWorker" -}}pod-worker
{{- else -}}{{ .component }}
{{- end -}}
{{- end -}}

{{- define "obsr.componentFullname" -}}
{{- include "obsr.suffixedName" (dict "root" .root "suffix" (include "obsr.componentName" .)) -}}
{{- end -}}

{{- define "obsr.component" -}}
{{- get .root.Values (include "obsr.valuesKey" .) | default dict | toYaml -}}
{{- end -}}

{{- define "obsr.valuesKey" -}}
{{- ternary "migrations" .component (eq .component "migrate") -}}
{{- end -}}

{{- define "obsr.releaseSelectorLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/part-of: obsr
{{- end -}}

{{- define "obsr.selectorLabels" -}}
{{ include "obsr.releaseSelectorLabels" .root }}
app.kubernetes.io/component: {{ include "obsr.componentName" . | quote }}
{{- with .shard }}
obsr.io/storage-shard: {{ .name | quote }}
{{- end }}
{{- with .arch }}
obsr.io/scheduler-arch: {{ . | quote }}
{{- end }}
{{- end -}}

{{- define "obsr.labels" -}}
{{ include "obsr.selectorLabels" . }}
app.kubernetes.io/name: {{ .root.Chart.Name | quote }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | replace "+" "_" | trunc 63 | trimAll "._-" | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" | trunc 63 | trimAll "._-" | quote }}
{{- end -}}

{{/*
Image context: root, component, optional default imageName.
Name overrides replace the suffix of obsr-<name>, not the registry.
*/}}
{{- define "obsr.image" -}}
{{- $values := get .root.Values (include "obsr.valuesKey" .) | default dict -}}
{{- $image := $values.image | default dict -}}
{{- $name := default (include "obsr.componentName" .) .imageName -}}
{{- $repository := printf "obsr-%s" (default $name $image.name) -}}
{{- with .root.Values.global.image.registry -}}
{{- $repository = printf "%s/%s" . $repository -}}
{{- end -}}
{{- printf "%s:%s" $repository (default .root.Chart.AppVersion $image.tag) -}}
{{- with $image.digest -}}{{ printf "@%s" . }}{{- end -}}
{{- end -}}
