{{- define "obsr.workerConfig" -}}
{{- $worker := .Values.worker -}}
{{- if not $worker.privileged -}}
  {{- fail "worker.enabled requires explicit worker.privileged: true" -}}
{{- end -}}
{{- if not $worker.nodeSelector -}}
  {{- fail "worker.nodeSelector must select dedicated build nodes" -}}
{{- end -}}
{{- $_ := required "worker.oidc.existingSecret must name the worker OIDC credential Secret" $worker.oidc.existingSecret -}}
{{- $_ := required "worker.config.gateway.url is required" $worker.config.gateway.url -}}
{{- $_ := required "worker.config.oidc.issuer is required" $worker.config.oidc.issuer -}}
{{- if not $worker.config.storage.trusted_origins -}}
  {{- fail "worker.config.storage.trusted_origins must list the trusted HTTPS storage origins" -}}
{{- end -}}

{{- $config := deepCopy $worker.config -}}
{{- $mounts := dict
    "oidc" (dict "client_secret_file" "/etc/obsr/secrets/oidc/client-secret")
    "build" (dict "obs_build" "/usr/bin/build" "root_dir" "/var/lib/obsr-worker/roots")
    "cache" (dict "dir" "/var/lib/obsr-worker/cache")
    "telemetry" (dict "listen" (printf "0.0.0.0:%s" (include "obsr.adminPort" .)))
-}}
{{- if .Values.global.trustedCA -}}
  {{- $ca := dict "ca_file" "/etc/obsr/ca/ca.crt" -}}
  {{- $_ := mergeOverwrite $mounts (dict "gateway" $ca "storage" (deepCopy $ca) "oidc" (deepCopy $ca)) -}}
{{- end -}}
{{- if $worker.gatewayMtls.existingSecret -}}
  {{- $_ := mergeOverwrite $mounts (dict "gateway" (dict
    "cert_file" "/etc/obsr/secrets/gateway/tls.crt"
    "key_file" "/etc/obsr/secrets/gateway/tls.key")) -}}
{{- end -}}
{{- if $worker.storageMtls.existingSecret -}}
  {{- $_ := mergeOverwrite $mounts (dict "storage" (dict
    "client_identity_file" "/etc/obsr/secrets/storage/identity.pem")) -}}
{{- end -}}
{{- mergeOverwrite $config $mounts | toYaml -}}
{{- end -}}
