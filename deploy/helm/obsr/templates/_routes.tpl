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

{{- define "obsr.routeEnabled" -}}
{{- $component := get .root.Values .route.component -}}
{{- if and $component $component.enabled (or (ne .name "download") (include "obsr.downloadEnabled" .root)) -}}
true
{{- end -}}
{{- end -}}

{{- define "obsr.routeHostnameExclusive" -}}
{{- range $name, $route := .root.Values.routing.routes -}}
  {{- if and (ne $name $.name) (include "obsr.routeEnabled" (dict "root" $.root "name" $name "route" $route)) -}}
    {{- $other := include "obsr.routeHostname" (dict "root" $.root "host" $route.host "name" $name) -}}
    {{- if include "obsr.routeHostnamesOverlap" (list $.hostname $other) -}}
      {{- fail (printf "routing.routes.%s requires an exclusive hostname: %q overlaps routing.routes.%s hostname %q" $.name $.hostname $name $other) -}}
    {{- end -}}
  {{- end -}}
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
