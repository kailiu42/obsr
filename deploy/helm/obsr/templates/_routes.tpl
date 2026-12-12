{{- define "obsr.downloadEnabled" -}}
{{- if and .Values.publisher.enabled (ne .Values.routing.mode "none") (get (.Values.routing.routes | default dict) "download") -}}true{{- end -}}
{{- end -}}

{{- define "obsr.routeName" -}}
{{- $suffix := ternary "ui-api" .name (eq .name "uiApi") -}}
{{- $name := printf "%s-%s" (include "obsr.fullname" .root) $suffix -}}
{{- if gt (len $name) 63 -}}
{{- printf "%s-%s" ($name | trunc 54 | trimSuffix "-") ($name | sha256sum | trunc 8) -}}
{{- else -}}
{{- $name -}}
{{- end -}}
{{- end -}}

{{- define "obsr.routeHostname" -}}
{{- $key := .host -}}
{{- if and (eq .root.Values.routing.layout "single") (eq $key "build") -}}
  {{- $key = "api" -}}
{{- end -}}
{{- with get .root.Values.routing.hosts $key -}}
  {{- . -}}
{{- else -}}
  {{- $domain := required (printf "routing.routes.%s requires routing.hosts.%s or global.domain" .name $key) .root.Values.global.domain -}}
  {{- printf "%s.%s" $key $domain -}}
{{- end -}}
{{- end -}}

{{- /* Gateway API wildcards match one or more complete DNS labels. */ -}}
{{- define "obsr.routeHostnamesOverlap" -}}
{{- $a := index . 0 -}}
{{- $b := index . 1 -}}
{{- if or (eq $a $b) (and (hasPrefix "*." $a) (hasSuffix (trimPrefix "*" $a) $b)) (and (hasPrefix "*." $b) (hasSuffix (trimPrefix "*" $b) $a)) -}}
true
{{- end -}}
{{- end -}}
