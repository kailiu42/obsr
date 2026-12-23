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

{{- define "obsr.serviceRunner.controlURL" -}}
{{- printf "https://%s:8445" (include "obsr.serviceRunner.host" (dict "root" . "component" "service-runner-proxy-control")) -}}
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
{{- if and .Values.serviceRunner.proxy.enabled .Values.serviceRunner.proxy.allowedOrigins -}}
  {{- $_ := set $policy "download_egress" (include "obsr.serviceRunner.proxyConfig" . | fromJson) -}}
{{- end -}}
{{- mustToJson $policy -}}
{{- end -}}

{{- define "obsr.serviceRunner.validate" -}}
{{- $runner := .Values.serviceRunner -}}
{{- $proxy := $runner.proxy -}}
{{- $layer := $runner.layerSync | default dict -}}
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
{{- if $proxy.enabled -}}
  {{- if and (or (not $layer.enabled) $proxy.allowedOrigins) (not $runner.sandbox.downloadImage) -}}
    {{- fail "serviceRunner.proxy.enabled requires a digest-pinned serviceRunner.sandbox.downloadImage" -}}
  {{- end -}}
  {{- if and (not $layer.enabled) (not $proxy.allowedOrigins) -}}
    {{- fail "serviceRunner.proxy.enabled without layer sync requires serviceRunner.proxy.allowedOrigins" -}}
  {{- end -}}
  {{- if or (eq $runner.transfer.clusterIP $proxy.clusterIP $proxy.dns.serviceIP)
            (eq $proxy.clusterIP $proxy.dns.serviceIP)
            (eq $namespace $proxy.dns.namespace) -}}
    {{- fail "serviceRunner transfer, proxy and DNS Service IPs must be distinct; DNS must be outside the sandbox" -}}
  {{- end -}}
{{- end -}}
{{- if $layer.enabled -}}
  {{- if not $proxy.enabled -}}
    {{- fail "serviceRunner.layerSync.enabled requires serviceRunner.proxy.enabled" -}}
  {{- end -}}
  {{- if not $proxy.controlSecret -}}
    {{- fail "serviceRunner.layerSync.enabled requires serviceRunner.proxy.controlSecret" -}}
  {{- end -}}
  {{- if gt (int64 $layer.limits.maxFileBytes) (int64 $layer.limits.maxTotalBytes) -}}
    {{- fail "serviceRunner.layerSync.limits.maxFileBytes must not exceed maxTotalBytes" -}}
  {{- end -}}
  {{- include "obsr.serviceRunner.validateOrigins" . -}}
{{- end -}}
{{- end -}}

{{- define "obsr.serviceRunner.originPort" -}}
{{- $host := (urlParse .).host -}}
{{- $port := 443 -}}
{{- if contains ":" $host -}}
  {{- $port = int (last (splitList ":" $host)) -}}
{{- end -}}
{{- if gt $port 65535 -}}
  {{- fail (printf "invalid port in serviceRunner origin %q" .) -}}
{{- end -}}
{{- $port -}}
{{- end -}}

{{- define "obsr.serviceRunner.originKey" -}}
{{- $port := include "obsr.serviceRunner.originPort" . -}}
{{- printf "%s:%s" (first (splitList ":" (urlParse .).host)) $port -}}
{{- end -}}

{{- define "obsr.serviceRunner.nonPublicCIDRs" -}}
{{- mustToJson (list "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "127.0.0.0/8" "169.254.0.0/16"
    "172.16.0.0/12" "192.0.0.0/24" "192.0.2.0/24" "192.88.99.0/24" "192.168.0.0/16"
    "198.18.0.0/15" "198.51.100.0/24" "203.0.113.0/24" "224.0.0.0/4" "240.0.0.0/4") -}}
{{- end -}}

{{- define "obsr.serviceRunner.metadataCIDRs" -}}
{{- mustToJson (list "100.100.100.200/32" "168.63.129.16/32") -}}
{{- end -}}

{{- /* IPv4 CIDR as a half-open integer interval, using integer arithmetic throughout. */ -}}
{{- define "obsr.serviceRunner.cidrRange" -}}
{{- $parts := splitList "/" . -}}
{{- $address := int64 0 -}}
{{- range splitList "." (first $parts) -}}
  {{- $address = add (mul $address 256) (int64 .) -}}
{{- end -}}
{{- $size := int64 1 -}}
{{- range until (int (sub 32 (int (last $parts)))) -}}
  {{- $size = mul $size 2 -}}
{{- end -}}
{{- $start := mul (div $address $size) $size -}}
{{- if ne $address $start -}}
  {{- fail (printf "serviceRunner CIDR %q must be aligned to its network boundary" .) -}}
{{- end -}}
{{- mustToJson (dict "start" $start "end" (add $start $size)) -}}
{{- end -}}

{{- define "obsr.serviceRunner.validateOrigins" -}}
{{- $runner := .Values.serviceRunner -}}
{{- $proxy := $runner.proxy -}}
{{- $public := dict -}}
{{- range $proxy.allowedOrigins -}}
  {{- $_ := set $public (include "obsr.serviceRunner.originKey" .) true -}}
{{- end -}}
{{- range $runner.layerSync.allowedOrigins -}}
  {{- $_ := include "obsr.serviceRunner.originPort" . -}}
{{- end -}}
{{- $secrets := dict $proxy.tlsSecret true $runner.transfer.tlsSecret true -}}
{{- $controller := dict "root" . "component" "serviceRunner" "dependencies" (list "database" "redis") -}}
{{- range include "obsr.secretFiles" $controller | fromYaml -}}
  {{- $_ := set $secrets .name true -}}
{{- end -}}
{{- if hasKey $secrets $proxy.controlSecret -}}
  {{- fail "serviceRunner.proxy.controlSecret must be separate from other controller and proxy Secrets" -}}
{{- end -}}
{{- $_ := set $secrets $proxy.controlSecret true -}}
{{- $private := dict -}}
{{- range $origin := $proxy.privateOrigins -}}
  {{- $key := include "obsr.serviceRunner.originKey" $origin.origin -}}
  {{- if or (hasKey $private $key) (hasKey $public $key) -}}
    {{- fail (printf "serviceRunner.proxy.privateOrigins origin %q must be unique and not in proxy.allowedOrigins" $origin.origin) -}}
  {{- end -}}
  {{- $_ := set $private $key true -}}
{{- end -}}
{{- range $credential := $proxy.credentials -}}
  {{- $_ := include "obsr.serviceRunner.originPort" $credential.origin -}}
  {{- if hasKey $secrets $credential.name -}}
    {{- fail (printf "serviceRunner.proxy.credentials Secret %q must be unique and separate from other controller and proxy Secrets" $credential.name) -}}
  {{- end -}}
  {{- $_ := set $secrets $credential.name true -}}
  {{- /* Only unreserved bytes other than dots may use percent escapes. */ -}}
  {{- if or (regexMatch `//|/\.\.?(/|$)` $credential.pathPrefix)
            (contains "%" (regexReplaceAll `(?i)%(2d|3[0-9]|4[1-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9ae])` $credential.pathPrefix "")) -}}
    {{- fail "invalid pathPrefix in serviceRunner.proxy.credentials" -}}
  {{- end -}}
{{- end -}}
{{- if $proxy.privateOrigins -}}
  {{- $privateRoutable := list "10.0.0.0/8" "100.64.0.0/10" "172.16.0.0/12" "192.168.0.0/16" -}}
  {{- $blocked := dict -}}
  {{- $serviceCIDRs := list (printf "%s/32" $runner.transfer.clusterIP)
      (printf "%s/32" $proxy.clusterIP) (printf "%s/32" $proxy.dns.serviceIP) -}}
  {{- range concat $proxy.protectedCIDRs $serviceCIDRs (include "obsr.serviceRunner.metadataCIDRs" . | fromJsonArray) -}}
    {{- $_ := set $blocked . (include "obsr.serviceRunner.cidrRange" . | fromJson) -}}
  {{- end -}}
  {{- range include "obsr.serviceRunner.nonPublicCIDRs" . | fromJsonArray -}}
    {{- if not (has . $privateRoutable) -}}
      {{- $_ := set $blocked . (include "obsr.serviceRunner.cidrRange" . | fromJson) -}}
    {{- end -}}
  {{- end -}}
  {{- range $proxy.privateOrigins -}}
    {{- range $cidr := .cidrs -}}
      {{- $bounds := include "obsr.serviceRunner.cidrRange" $cidr | fromJson -}}
      {{- range $protected, $range := $blocked -}}
        {{- if and (lt $bounds.start $range.end) (lt $range.start $bounds.end) -}}
          {{- fail (printf "serviceRunner.proxy.privateOrigins CIDR %s overlaps protected CIDR %s" $cidr $protected) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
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
    {{- with .network }}
    obsr.io/network: {{ . | quote }}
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
  {{- with .clusterIP }}
  clusterIP: {{ . | quote }}
  {{- end }}
  ipFamilyPolicy: SingleStack
  ipFamilies: [IPv4]
  selector:
    {{- include "obsr.selectorLabels" (.selectorContext | default .context) | nindent 4 }}
  ports:
    - name: https
      port: {{ .port }}
      targetPort: {{ .port }}
      protocol: TCP
    {{- with .scmPort }}
    - name: scm
      port: {{ . }}
      targetPort: {{ . }}
      protocol: TCP
    {{- end }}
{{- end -}}
