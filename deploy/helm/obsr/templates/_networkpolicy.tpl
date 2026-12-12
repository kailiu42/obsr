{{- define "obsr.networkPolicy" -}}
{{- $policy := .root.Values.networkPolicy -}}
{{- $allow := get $policy.allow .component | default dict -}}
{{- $components := $allow.components | default list -}}
{{- $ports := $allow.ports -}}
{{- $signer := eq .component "signer" -}}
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
  {{- range $allow.ports -}}
    {{- if ne (toString .) (first $ports) -}}
      {{- fail (printf "networkPolicy.allow.%s.ports may only list storage port %s" $.component (first $ports)) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and (eq .component "repostore") .root.Values.dispatcher.enabled -}}
  {{- $components = append $components "dispatcher" | uniq -}}
{{- end -}}
{{- $gateway := $allow.gateway -}}
{{- if and (eq .component "repostore") (not (hasKey $allow "gateway")) (include "obsr.downloadEnabled" .root) -}}
  {{- $gateway = true -}}
{{- end -}}
{{- $appIngress := or $components $gateway -}}
{{- $ingress := or $appIngress $allow.metrics -}}
{{- $egress := list -}}
{{- if or $signer $policy.egress.enabled -}}
  {{- $egress = $allow.egress | default list -}}
  {{- if eq .component "scheduler" -}}
    {{- if not $egress -}}
      {{- fail "networkPolicy.allow.scheduler.egress must allow PostgreSQL and DNS when scheduler egress is restricted" -}}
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
{{- if and $policy.egress.enabled (eq .component "repostore") .root.Values.signer.enabled -}}
  {{- $peer := include "obsr.selectorLabels" (dict "root" .root "component" "signer") | fromYaml -}}
  {{- $rule := dict "to" (list (dict "podSelector" (dict "matchLabels" $peer))) "ports" (list (dict "protocol" "TCP" "port" (int (include "obsr.signer.port" .)))) -}}
  {{- $egress = append ($egress | default list) $rule -}}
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
