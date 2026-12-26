{{- define "obsr.networkPolicy" -}}
{{- $policy := .root.Values.networkPolicy -}}
{{- $allow := get $policy.allow .component | default dict -}}
{{- $components := $allow.components | default list -}}
{{- $ports := $allow.ports -}}
{{- $signer := eq .component "signer" -}}
{{- $buildinfo := and .root.Values.scheduler.enabled .root.Values.scheduler.buildinfo.enabled -}}
{{- $buildinfoIngress := and $buildinfo .root.Values.api.enabled (eq .component "scheduler") -}}
{{- if $signer -}}
  {{- $components = list "repostore" "api" -}}
  {{- $ports = list (include "obsr.signer.port" .) -}}
  {{- if not $allow.egress -}}
    {{- fail "networkPolicy.allow.signer.egress must allow PostgreSQL, the Kubernetes API and DNS" -}}
  {{- end -}}
{{- end -}}
{{- if include "obsr.isStorage" .component -}}
  {{- $ports = list (include "obsr.storagePort" .) -}}
  {{- if .root.Values.scheduler.enabled -}}
    {{- $components = append $components "scheduler" | mustUniq -}}
  {{- end -}}
  {{- if and (eq .component "srcstore" "repostore") .root.Values.repostore.enabled -}}
    {{- $components = append $components "repostore" | mustUniq -}}
  {{- end -}}
  {{- range $allow.ports -}}
    {{- if ne (toString .) (first $ports) -}}
      {{- fail (printf "networkPolicy.allow.%s.ports may only list storage port %s" $.component (first $ports)) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and (eq .component "repostore") .root.Values.dispatcher.enabled -}}
  {{- $components = append $components "dispatcher" | uniq -}}
{{- end -}}
{{- if and (eq .component "srcstore") .root.Values.serviceRunner.enabled -}}
  {{- $components = append $components "serviceRunner" | mustUniq -}}
{{- end -}}
{{- if and (eq .component "srcstore") .root.Values.planner.enabled -}}
  {{- $components = append $components "planner" | mustUniq -}}
{{- end -}}
{{- if eq .component "srcstore" -}}
  {{- $components = append $components "srcstore" | mustUniq -}}
{{- end -}}
{{- $gateway := $allow.gateway -}}
{{- if and (eq .component "repostore") (not (hasKey $allow "gateway")) (include "obsr.downloadEnabled" .root) -}}
  {{- $gateway = true -}}
{{- end -}}
{{- $appIngress := or $components $gateway -}}
{{- $mcpIngress := and (eq .component "api") .root.Values.mcp.enabled -}}
{{- $ingress := or $appIngress $allow.metrics $buildinfoIngress $mcpIngress -}}
{{- $egress := list -}}
{{- if or $signer $policy.egress.enabled -}}
  {{- $egress = $allow.egress | default list -}}
  {{- if eq .component "scheduler" "repostore" -}}
    {{- if and (eq .component "scheduler") (not $egress) -}}
      {{- $tokenReview := ternary ", the Kubernetes API," "" $buildinfo -}}
      {{- fail (printf "networkPolicy.allow.scheduler.egress must allow PostgreSQL%s and DNS when scheduler egress is restricted" $tokenReview) -}}
    {{- end -}}
    {{- $stores := list -}}
    {{- range $store := list "srcstore" "repostore" -}}
      {{- if (get $.root.Values $store).enabled -}}
        {{- $labels := include "obsr.selectorLabels" (dict "root" $.root "component" $store) | fromYaml -}}
        {{- $stores = append $stores (dict "podSelector" (dict "matchLabels" $labels)) -}}
      {{- end -}}
    {{- end -}}
    {{- if $stores -}}
      {{- $port := include "obsr.storagePort" . | int -}}
      {{- $egress = append $egress (dict "to" $stores "ports" (list (dict "protocol" "TCP" "port" $port))) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and $policy.egress.enabled (eq .component "repostore" "api") .root.Values.signer.enabled -}}
  {{- $peer := include "obsr.selectorLabels" (dict "root" .root "component" "signer") | fromYaml -}}
  {{- $rule := dict "to" (list (dict "podSelector" (dict "matchLabels" $peer))) "ports" (list (dict "protocol" "TCP" "port" (int (include "obsr.signer.port" .)))) -}}
  {{- $egress = append ($egress | default list) $rule -}}
{{- end -}}
{{- if and $policy.egress.enabled (eq .component "api") $buildinfo -}}
  {{- $peer := include "obsr.selectorLabels" (dict "root" .root "component" "scheduler") | fromYaml -}}
  {{- $port := include "obsr.scheduler.buildinfoPort" . | int -}}
  {{- $egress = append $egress (dict "to" (list (dict "podSelector" (dict "matchLabels" $peer))) "ports" (list (dict "protocol" "TCP" "port" $port))) -}}
{{- end -}}
{{- if and $policy.egress.enabled (eq .component "srcstore") -}}
  {{- $peer := include "obsr.selectorLabels" . | fromYaml -}}
  {{- $port := include "obsr.storagePort" . | int -}}
  {{- $egress = append $egress (dict "to" (list (dict "podSelector" (dict "matchLabels" $peer))) "ports" (list (dict "protocol" "TCP" "port" $port))) -}}
{{- end -}}
{{- if and $policy.egress.enabled .root.Values.cachestore.enabled (has .component (include "obsr.cachestore.clients" .root | fromYamlArray)) -}}
  {{- $peer := include "obsr.selectorLabels" (dict "root" .root "component" "cachestore") | fromYaml -}}
  {{- $port := include "obsr.cachestore.port" . | int -}}
  {{- $egress = append $egress (dict "to" (list (dict "podSelector" (dict "matchLabels" $peer))) "ports" (list (dict "protocol" "TCP" "port" $port))) -}}
{{- end -}}
{{- if or $ingress $egress }}
{{- if and $appIngress (not $ports) -}}
{{- fail (printf "networkPolicy.allow.%s.ports must list the destination ports for component or Gateway traffic" .component) -}}
{{- end }}
{{- if and $gateway (not $policy.gatewayFrom) -}}
{{- fail "networkPolicy.gatewayFrom must select the Gateway data plane" -}}
{{- end }}
{{- if and $allow.metrics (not $policy.metricsFrom) -}}
{{- fail "networkPolicy.metricsFrom must select a peer when allowing metrics" -}}
{{- end }}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ include "obsr.componentFullname" . }}
  labels:
    {{- include "obsr.labels" . | nindent 4 }}
spec:
  podSelector:
    matchLabels:
      {{- if $signer }}
      {{- include "obsr.releaseSelectorLabels" .root | nindent 6 }}
    matchExpressions:
      - key: app.kubernetes.io/component
        operator: In
        values: [signer, signer-key]
      {{- else }}
      {{- include "obsr.selectorLabels" . | nindent 6 }}
      {{- end }}
  policyTypes:
    {{- if $ingress }}
    - Ingress
    {{- end }}
    {{- if $egress }}
    - Egress
    {{- end }}
  {{- if $ingress }}
  ingress:
    {{- if $appIngress }}
    - from:
        {{- range $components }}
        - podSelector:
            matchLabels:
              {{- include "obsr.selectorLabels" (dict "root" $.root "component" .) | nindent 14 }}
        {{- end }}
        {{- if $gateway }}
        - {{ toYaml $policy.gatewayFrom | indent 10 | trim }}
        {{- end }}
      ports:
        {{- range $ports }}
        - protocol: TCP
          port: {{ . }}
        {{- end }}
    {{- end }}
    {{- if $mcpIngress }}
    - from:
        - podSelector:
            matchLabels:
              {{- include "obsr.selectorLabels" (dict "root" .root "component" "mcp") | nindent 14 }}
      ports:
        - protocol: TCP
          port: 8443
    {{- end }}
    {{- if $buildinfoIngress }}
    - from:
        - podSelector:
            matchLabels:
              {{- include "obsr.selectorLabels" (dict "root" .root "component" "api") | nindent 14 }}
      ports:
        - protocol: TCP
          port: {{ include "obsr.scheduler.buildinfoPort" . }}
    {{- end }}
    {{- if $allow.metrics }}
    - from:
        - {{ toYaml $policy.metricsFrom | indent 10 | trim }}
      ports:
        - protocol: TCP
          port: {{ include "obsr.adminPort" . }}
        {{- if and (eq .component "repostore") .root.Values.publisher.enabled }}
        - protocol: TCP
          port: {{ include "obsr.adminPort" (dict "component" "publisher") }}
        {{- end }}
    {{- end }}
  {{- end }}
  {{- if $egress }}
  egress:
    {{- toYaml $egress | nindent 4 }}
  {{- end }}
{{- end }}
{{- end -}}
