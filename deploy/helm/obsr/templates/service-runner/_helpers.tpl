{{- define "obsr.serviceRunner.identity" -}}
{{- $fullname := include "obsr.fullname" . -}}
{{- if gt (len $fullname) 48 -}}
  {{- $fullname = printf "%s-%s" ($fullname | trunc 39 | trimSuffix "-") ($fullname | sha256sum | trunc 8) -}}
{{- end -}}
{{- printf "system:serviceaccount:%s:%s-service-runner" .Release.Namespace $fullname -}}
{{- end -}}

{{- define "obsr.serviceRunner.account" -}}
{{- include "obsr.serviceRunner.identity" . | splitList ":" | last -}}
{{- end -}}

{{- define "obsr.serviceRunner.image" -}}
{{- $image := .Values.serviceRunner.image -}}
{{- $registry := .Values.global.image.registry -}}
{{- $host := first (splitList "/" $registry) -}}
{{- if not (regexMatch `^[a-z0-9][a-z0-9.-]*[.:][a-z0-9][a-z0-9.:-]*$` $host) -}}
  {{- fail "serviceRunner requires global.image.registry to include a fully qualified registry" -}}
{{- end -}}
{{- printf "%s/obsr-%s@%s" $registry (default "service-runner" $image.name) $image.digest -}}
{{- end -}}

{{- define "obsr.serviceRunner.host" -}}
{{- printf "%s.%s.svc" (include "obsr.componentFullname" .) .root.Release.Namespace -}}
{{- end -}}

{{- define "obsr.serviceRunner.transferURL" -}}
{{- printf "https://%s:8443" (include "obsr.serviceRunner.host" (dict "root" . "component" "serviceRunner")) -}}
{{- end -}}

{{- define "obsr.serviceRunner.proxyURL" -}}
{{- printf "https://%s:8444" (include "obsr.serviceRunner.host" (dict "root" . "component" "service-runner-proxy")) -}}
{{- end -}}

{{- define "obsr.serviceRunner.jobLabels" -}}
app.kubernetes.io/name: obsr-source-service-job
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "obsr.serviceRunner.proxyConfig" -}}
{{- mustToJson (dict "proxy_url" (include "obsr.serviceRunner.proxyURL" .)
    "allowed_origins" .Values.serviceRunner.proxy.allowedOrigins) -}}
{{- end -}}

{{- define "obsr.serviceRunner.sourcePolicy" -}}
{{- $policy := dict "disabled_programs" .Values.serviceRunner.sourceService.disabledPrograms -}}
{{- if .Values.serviceRunner.proxy.enabled -}}
  {{- $_ := set $policy "download_egress" (include "obsr.serviceRunner.proxyConfig" . | fromJson) -}}
{{- end -}}
{{- mustToJson $policy -}}
{{- end -}}

{{- define "obsr.serviceRunner.validate" -}}
{{- $runner := .Values.serviceRunner -}}
{{- $namespace := $runner.sandbox.namespace -}}
{{- if or (eq $namespace .Release.Namespace) (eq $namespace "default") (hasPrefix "kube-" $namespace) -}}
  {{- fail "serviceRunner.sandbox.namespace must be a dedicated non-system namespace, separate from the release" -}}
{{- end -}}
{{- if not (semverCompare ">=1.34.0-0" .Capabilities.KubeVersion.Version) -}}
  {{- fail "serviceRunner requires Kubernetes 1.34 or newer" -}}
{{- end -}}
{{- if not .Values.srcstore.enabled -}}
  {{- fail "serviceRunner requires srcstore.enabled" -}}
{{- end -}}
{{- if eq .Values.storageAuth.audience "obsr.source.service.v1" -}}
  {{- fail "storageAuth.audience must not match the dedicated source runner audience" -}}
{{- end -}}
{{- if not .Values.networkPolicy.enabled -}}
  {{- fail "serviceRunner requires networkPolicy.enabled" -}}
{{- end -}}
{{- if hasKey .Values.networkPolicy.allow "serviceRunner" -}}
  {{- fail "use serviceRunner.controllerEgress, not networkPolicy.allow.serviceRunner" -}}
{{- end -}}
{{- if and .Values.networkPolicy.egress.enabled (not $runner.controllerEgress) -}}
  {{- fail "serviceRunner.controllerEgress must allow the trusted controller's DNS, database, Kubernetes API and optional Valkey connections" -}}
{{- end -}}
{{- if hasKey .Values.global.config "source_service" -}}
  {{- fail "set source-service policy through serviceRunner.sourceService and serviceRunner.proxy, not global.config.source_service" -}}
{{- end -}}
{{- if hasKey (.Values.srcstore.config | default dict) "source_service" -}}
  {{- fail "set source-service policy through serviceRunner.sourceService and serviceRunner.proxy, not srcstore.config.source_service" -}}
{{- end -}}
{{- if $runner.proxy.enabled -}}
  {{- if not $runner.sandbox.downloadImage -}}
    {{- fail "serviceRunner.proxy.enabled requires a digest-pinned serviceRunner.sandbox.downloadImage" -}}
  {{- end -}}
  {{- if or (eq $runner.transfer.clusterIP $runner.proxy.clusterIP $runner.proxy.dns.serviceIP)
            (eq $runner.proxy.clusterIP $runner.proxy.dns.serviceIP)
            (eq $namespace $runner.proxy.dns.namespace) -}}
    {{- fail "serviceRunner transfer, proxy and DNS Service IPs must be distinct; DNS must be outside the sandbox" -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "obsr.serviceRunner.tlsVolume" -}}
- name: tls
  secret:
    secretName: {{ . | quote }}
    defaultMode: 288 # 0440
    items:
      - key: tls.crt
        path: tls.crt
      - key: tls.key
        path: tls.key
{{- end -}}

{{- define "obsr.serviceRunner.sandboxPeer" -}}
namespaceSelector:
  matchLabels:
    kubernetes.io/metadata.name: {{ .root.Values.serviceRunner.sandbox.namespace | quote }}
podSelector:
  matchLabels:
    {{- include "obsr.serviceRunner.jobLabels" .root | nindent 4 }}
    {{- if .download }}
    obsr.io/network: download
    {{- end }}
{{- end -}}

{{- define "obsr.serviceRunner.trustedPeer" -}}
namespaceSelector:
  matchLabels:
    kubernetes.io/metadata.name: {{ .root.Release.Namespace | quote }}
podSelector:
  matchLabels:
    {{- include "obsr.selectorLabels" . | nindent 4 }}
{{- end -}}

{{- define "obsr.serviceRunner.service" -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "obsr.componentFullname" .context }}
  namespace: {{ .root.Release.Namespace | quote }}
  labels:
    {{- include "obsr.labels" .context | nindent 4 }}
spec:
  type: ClusterIP
  clusterIP: {{ .clusterIP | quote }}
  ipFamilyPolicy: SingleStack
  ipFamilies: [IPv4]
  selector:
    {{- include "obsr.selectorLabels" .context | nindent 4 }}
  ports:
    - name: https
      port: {{ .port }}
      targetPort: {{ .port }}
      protocol: TCP
{{- end -}}
