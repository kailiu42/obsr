{{/*
Pod/config helpers accept root, component, and a dependencies list (database,
redis, oidc) chosen by the role. For component=migrate the runtime role is admin.
*/}}
{{- define "obsr.podSecurity" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  {{- if .publisher }}
  runAsUser: 10001
  runAsGroup: 10001
  {{- end }}
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "obsr.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: [ALL]
{{- end -}}

{{- define "obsr.adminPort" -}}{{ ternary "9465" "9464" (eq .component "publisher") }}{{- end -}}
{{- define "obsr.adminPortName" -}}{{ ternary "publisher-admin" "admin" (eq .component "publisher") }}{{- end -}}

{{- define "obsr.adminContainerPort" -}}
- name: {{ include "obsr.adminPortName" . }}
  containerPort: {{ include "obsr.adminPort" . }}
  protocol: TCP
{{- end -}}

{{- define "obsr.adminProbes" -}}
livenessProbe:
  httpGet:
    path: /livez
    port: {{ include "obsr.adminPortName" . }}
{{- if ne .component "publisher" }}
readinessProbe:
  httpGet:
    path: /readyz
    port: {{ include "obsr.adminPortName" . }}
{{- end -}}
{{- end -}}

{{- define "obsr.tokenReviewDirectory" -}}/var/run/secrets/obsr/kubernetes{{- end -}}

{{- define "obsr.tokenReviewConfig" -}}
{{- $directory := include "obsr.tokenReviewDirectory" . -}}
api_server: https://kubernetes.default.svc/
ca_file: {{ $directory }}/ca.crt
token_file: {{ $directory }}/token
{{- end -}}

{{- define "obsr.tokenReviewVolume" -}}
- name: reviewer
  projected:
    defaultMode: 288 # 0440
    sources:
      # Omit audience: the reviewer credential must be for the Kubernetes API.
      - serviceAccountToken:
          path: token
          expirationSeconds: 3600
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
{{- end -}}

{{- define "obsr.tokenReviewMount" -}}
- name: reviewer
  mountPath: {{ include "obsr.tokenReviewDirectory" . }}
  readOnly: true
{{- end -}}

{{- define "obsr.configFilename" -}}
{{- if eq .component "migrate" -}}admin.yaml
{{- else -}}{{ include "obsr.componentName" . }}.yaml
{{- end -}}
{{- end -}}

{{- define "obsr.configName" -}}
{{- $suffix := default (include "obsr.componentName" .) .nameSuffix -}}
{{- with .shard -}}
  {{- $suffix = printf "%s-%s" $suffix .name -}}
{{- end -}}
{{- include "obsr.suffixedName" (dict "root" .root "suffix" (printf "%s-config" $suffix)) -}}
{{- end -}}

{{- define "obsr.configData" -}}
{{- $config := dict -}}
{{- if eq .component "api" -}}
  {{- $config = include "obsr.api.configDefaults" . | fromYaml -}}
{{- else if eq .component "dispatcher" -}}
  {{- $config = include "obsr.dispatcher.configDefaults" . | fromYaml -}}
{{- end -}}
{{- range $dependency := .dependencies -}}
  {{- $values := get $.root.Values $dependency -}}
  {{- $isEndpoint := or (eq $dependency "database") (eq $dependency "redis") -}}
  {{- if and $isEndpoint $values.url -}}
    {{- $config = mustMergeOverwrite $config (dict $dependency (dict "url" $values.url)) -}}
  {{- end -}}
  {{- if and (eq $dependency "redis") $values.username -}}
    {{- $config = mustMergeOverwrite $config (dict "redis" (dict "username" $values.username)) -}}
  {{- end -}}
  {{- if $values.existingSecret -}}
    {{- $config = mustMergeOverwrite $config (deepCopy $values.config) -}}
  {{- end -}}
  {{- if and $isEndpoint $values.tls.caSecret -}}
    {{- $config = mustMergeOverwrite $config (deepCopy $values.tls.config) -}}
  {{- end -}}
{{- end -}}
{{- $values := get .root.Values (include "obsr.valuesKey" .) | default dict -}}
{{- $config = mustMergeOverwrite $config (deepCopy .root.Values.global.config) (deepCopy ($values.config | default dict)) -}}
{{- if eq .component "api" -}}
  {{- $_ := include "obsr.api.setWebClientSecrets" (dict "root" .root "config" $config) -}}
  {{- $_ := include "obsr.api.setPublicURLs" (dict "root" .root "public" $config.public) -}}
  {{- $_ := include "obsr.api.setMcp" (dict "root" .root "config" $config) -}}
  {{- $_ := include "obsr.api.setYocto" (dict "root" .root "config" $config) -}}
{{- end -}}
{{- toYaml $config -}}
{{- end -}}

{{- define "obsr.renderedConfig" -}}
{{- if .configData -}}
{{- .configData -}}
{{- else -}}
{{- include "obsr.configData" . -}}
{{- end -}}
{{- end -}}

{{- define "obsr.configMap" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ include "obsr.configName" . }}
  labels:
    {{- include "obsr.labels" . | nindent 4 }}
  {{- with .annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
data:
  {{ include "obsr.configFilename" . }}: |
    {{- include "obsr.renderedConfig" . | nindent 4 }}
{{- end -}}

{{- define "obsr.podAnnotations" -}}
{{- $values := get .root.Values (include "obsr.valuesKey" .) | default dict -}}
{{- $annotations := deepCopy ($values.podAnnotations | default dict) -}}
{{- $_ := set $annotations "checksum/config" (include "obsr.renderedConfig" . | sha256sum) -}}
{{- with .publisher -}}
  {{- $_ := set $annotations "checksum/publisher-config" (include "obsr.renderedConfig" . | sha256sum) -}}
{{- end -}}
{{- toYaml $annotations -}}
{{- end -}}

{{/*
Projection keys are normalized so operators can use Secrets with different
key names without changing the in-container paths or the runtime mappings.
*/}}
{{- define "obsr.secretFiles" -}}
{{- $refs := dict -}}
{{- $dependencies := default list .dependencies -}}
{{- $values := .root.Values -}}
{{- range $dependency := list "database" "redis" -}}
  {{- if has $dependency $dependencies -}}
    {{- with get $values $dependency -}}
      {{- if .existingSecret -}}
        {{- $_ := set $refs $dependency (dict "name" .existingSecret "items" (dict "password" .passwordKey)) -}}
      {{- end -}}
      {{- if .tls.caSecret -}}
        {{- $_ := set $refs (printf "%s-ca" $dependency) (dict "name" .tls.caSecret "items" (dict "ca.crt" .tls.caKey)) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and (has "oidc" $dependencies) $values.oidc.existingSecret -}}
  {{- $_ := set $refs "oidc" (dict "name" $values.oidc.existingSecret "items" (dict "client-secret" $values.oidc.clientSecretKey)) -}}
{{- end -}}
{{- if eq .component "api" -}}
  {{- with $values.api.introspection -}}
    {{- if .existingSecret -}}
      {{- $_ := set $refs "oidc-introspection" (dict "name" .existingSecret "items" (dict "client-secret" .key)) -}}
    {{- end -}}
  {{- end -}}
  {{- with $values.api.session -}}
    {{- if .existingSecret -}}
      {{- $_ := set $refs "api-session" (dict "name" .existingSecret "items" (dict "keys" .key)) -}}
    {{- end -}}
  {{- end -}}
  {{- if $values.mcp.enabled -}}
    {{- with $values.mcp.listenerTls -}}
      {{- $_ := set $refs "mcp-listener" (dict "name" .existingSecret "items" (dict "tls.crt" .certKey "tls.key" .keyKey "client-ca.crt" .clientCaKey)) -}}
    {{- end -}}
    {{- with $values.mcp.cursorKeys -}}
      {{- $_ := set $refs "mcp-cursor" (dict "name" .existingSecret "items" (dict "keys" .key)) -}}
    {{- end -}}
    {{- if $values.mcp.devDebug.enabled -}}
      {{- with $values.mcp.devDebug.database -}}
        {{- $_ := set $refs "dev-debug-database" (dict "name" .existingSecret "items" (dict "password" .passwordKey)) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- else if eq .component "mcp" -}}
  {{- with $values.mcp.apiTls -}}
    {{- $_ := set $refs "mcp-api" (dict "name" .existingSecret "items" (dict "ca.crt" .caKey "tls.crt" .certKey "tls.key" .keyKey)) -}}
  {{- end -}}
{{- end -}}
{{- toYaml $refs -}}
{{- end -}}

{{- define "obsr.secretMounts" -}}
{{- range $type, $_ := include "obsr.secretFiles" . | fromYaml }}
- name: {{ $type }}
  mountPath: /etc/obsr/secrets/{{ $type }}
  readOnly: true
{{- end -}}
{{- end -}}

{{- define "obsr.secretVolumes" -}}
{{- range $type, $ref := include "obsr.secretFiles" . | fromYaml }}
- name: {{ $type }}
  secret:
    secretName: {{ $ref.name | quote }}
    defaultMode: 288 # 0440: root and the pod's fsGroup
    items:
      {{- range $path, $key := $ref.items }}
      - key: {{ $key | quote }}
        path: {{ $path }}
      {{- end }}
{{- end -}}
{{- end -}}

{{- define "obsr.volumeMounts" -}}
volumeMounts:
  - name: {{ default "config" .configVolume }}
    mountPath: /etc/obsr/{{ include "obsr.configFilename" . }}
    subPath: {{ include "obsr.configFilename" . }}
    readOnly: true
  {{- with include "obsr.secretMounts" . | trim }}
  {{- . | nindent 2 }}
  {{- end }}
  {{- if and (ne .component "migrate") .root.Values.global.trustedCA }}
  - name: trusted-ca
    mountPath: /etc/obsr/ca
    readOnly: true
  {{- end }}
{{- end -}}

{{- define "obsr.volumes" -}}
volumes:
  - name: config
    configMap:
      name: {{ include "obsr.configName" . }}
  {{- with include "obsr.secretVolumes" . | trim }}
  {{- . | nindent 2 }}
  {{- end }}
  {{- if and (ne .component "migrate") .root.Values.global.trustedCA }}
  - name: trusted-ca
    configMap:
      name: {{ .root.Values.global.trustedCA | quote }}
      items:
        - key: ca.crt
          path: ca.crt
  {{- end }}
{{- end -}}

