{{- define "obsr.api.configDefaults" -}}
api:
  listen: 0.0.0.0:8080
probes:
  listen: "0.0.0.0:{{ include "obsr.adminPort" . }}"
public:
  domain_mode: {{ .root.Values.routing.layout }}
{{- if .root.Values.signer.enabled }}
signer:
  endpoint: {{ include "obsr.signer.endpoint" . | quote }}
{{- end }}
{{- with (include "obsr.scheduler.buildinfoEndpoints" .root | fromYaml) }}
buildinfo:
  endpoints:
    {{- toYaml . | nindent 4 }}
{{- end }}
oidc:
  audiences: [obsr-api]
  clock_skew: 30s
  jwks_cache_ttl: 10m
  {{- if .root.Values.global.trustedCA }}
  ca_file: /etc/obsr/ca/ca.crt
  {{- end }}
  {{- with .root.Values.api.introspection }}
    {{- if .existingSecret }}
  introspection:
    client_secret_file: /etc/obsr/secrets/oidc-introspection/client-secret
    {{- end }}
  {{- end }}
{{- end -}}

{{- define "obsr.api.buildinfoTokenVolume" -}}
- name: buildinfo-client-token
  projected:
    defaultMode: 288 # 0440
    sources:
      - serviceAccountToken:
          audience: {{ include "obsr.scheduler.buildinfoAudience" .root | quote }}
          path: token
          expirationSeconds: 3600
{{- end -}}

{{- define "obsr.api.buildinfoTokenMount" -}}
- name: buildinfo-client-token
  mountPath: /var/run/secrets/obsr/buildinfo
  readOnly: true
{{- end -}}

{{- define "obsr.api.yoctoEnabled" -}}
{{- if and .Values.api.enabled .Values.api.yocto.enabled .Values.cachestore.enabled -}}true{{- end -}}
{{- end -}}

{{- define "obsr.api.setYocto" -}}
{{- if include "obsr.api.yoctoEnabled" .root -}}
  {{- $yocto := .config.yocto | default dict -}}
  {{- $cache := dict "endpoint" (include "obsr.cachestore.endpoint" .) -}}
  {{- if .root.Values.cachestore.tls.caSecret -}}
    {{- $_ := set $cache "ca_file" (include "obsr.cachestore.caPath" .) -}}
  {{- end -}}
  {{- $_ := set $yocto "cache" (mustMergeOverwrite $cache ($yocto.cache | default dict)) -}}
  {{- $_ := set .config "yocto" $yocto -}}
{{- else -}}
  {{- $_ := unset .config "yocto" -}}
{{- end -}}
{{- end -}}

{{- define "obsr.api.setWebClientSecrets" -}}
{{- with .config.oidc.web_client -}}
  {{- if .client_id -}}
    {{- $session := $.root.Values.api.session | default dict -}}
    {{- if not $session.existingSecret -}}
      {{- fail "api.session.existingSecret is required when oidc.web_client.client_id is configured" -}}
    {{- end -}}
    {{- $_ := set . "session_keys_file" "/etc/obsr/secrets/api-session/keys" -}}
    {{- if and $.root.Values.oidc.existingSecret (not (hasKey . "client_secret_file")) (not (hasKey . "client_secret")) -}}
      {{- $_ := set . "client_secret_file" "/etc/obsr/secrets/oidc/client-secret" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "obsr.api.publicURL" -}}
{{- $route := get (.root.Values.routing.routes | default dict) .route | default dict -}}
{{- $host := include "obsr.routeHostname" (dict "root" .root "host" (default .host $route.host) "name" .route) -}}
{{- if hasPrefix "*." $host -}}
  {{- fail (printf "set api.config.public.%s when the route hostname %q is a wildcard" .key $host) -}}
{{- end -}}
https://{{ $host }}
{{- $port := int (default 443 .root.Values.routing.publicPort) -}}
{{- if ne $port 443 -}}
  {{- printf ":%d" $port -}}
{{- end -}}
{{- end -}}

{{- define "obsr.api.setPublicURLs" -}}
{{- $public := .public -}}
{{- if not (hasKey $public "api_url") -}}
  {{- $_ := set $public "api_url" (include "obsr.api.publicURL" (dict "root" .root "route" "api" "host" "api" "key" "api_url")) -}}
{{- end -}}
{{- if and (eq $public.domain_mode "split") (not (hasKey $public "ui_url")) -}}
  {{- $route := ternary "uiApi" "ui" (hasKey (.root.Values.routing.routes | default dict) "uiApi") -}}
  {{- $_ := set $public "ui_url" (include "obsr.api.publicURL" (dict "root" .root "route" $route "host" "build" "key" "ui_url")) -}}
{{- end -}}
{{- end -}}

{{- define "obsr.api.setMcp" -}}
{{- if .root.Values.mcp.enabled -}}
  {{- $origin := include "obsr.mcp.publicOrigin" .root -}}
  {{- range .config.oidc.audiences -}}
    {{- if or (eq . $origin) (eq . (printf "%s/readonly" $origin)) -}}
      {{- fail "API oidc.audiences must not contain either MCP audience" -}}
    {{- end -}}
  {{- end -}}
  {{- $mcp := dict
    "listen" "0.0.0.0:8443"
    "cert_file" "/etc/obsr/secrets/mcp-listener/tls.crt"
    "key_file" "/etc/obsr/secrets/mcp-listener/tls.key"
    "client_ca_file" "/etc/obsr/secrets/mcp-listener/client-ca.crt"
    "cursor_keys_file" "/etc/obsr/secrets/mcp-cursor/keys"
    "resource" $origin -}}
  {{- $debug := .root.Values.mcp.devDebug -}}
  {{- if $debug.enabled -}}
    {{- include "obsr.mcp.devDebug.validate" .root -}}
    {{- $kubernetes := dict
      "namespaces" $debug.namespaces
      "release" .root.Release.Name
      "token_file" "/var/run/secrets/obsr/dev-debug-kube/token"
      "ca_file" "/var/run/secrets/obsr/dev-debug-kube/ca.crt" -}}
    {{- if .root.Values.podWorker.enabled -}}
      {{- $_ := set $kubernetes "build_owner" .root.Values.podWorker.config.kubernetes.owner -}}
    {{- end -}}
    {{- $_ := set $mcp "dev_debug" (dict
      "grants" $debug.grants
      "kubernetes" $kubernetes
      "database" (dict
        "username" $debug.database.username
        "password_file" "/etc/obsr/secrets/dev-debug-database/password")) -}}
  {{- end -}}
  {{- $_ := set .config "mcp" $mcp -}}
{{- end -}}
{{- end -}}

{{- define "obsr.api.devDebugTokenVolume" -}}
- name: dev-debug-kube
  projected:
    defaultMode: 288 # 0440
    sources:
      # Omit audience to request a token for the Kubernetes API.
      - serviceAccountToken:
          path: token
          expirationSeconds: 3600
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
{{- end -}}

{{- define "obsr.api.devDebugTokenMount" -}}
- name: dev-debug-kube
  mountPath: /var/run/secrets/obsr/dev-debug-kube
  readOnly: true
{{- end -}}
