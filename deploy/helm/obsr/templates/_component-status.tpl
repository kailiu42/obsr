{{- define "obsr.componentStatus.enabled" -}}
{{- if or .Values.networkPolicy.enabled .Values.componentStatus.enabled -}}true{{- end -}}
{{- end -}}

{{- define "obsr.componentStatus.roles" -}}
{{- $roles := list -}}
{{- range $component := list "srcstore" "repostore" "scheduler" "dispatcher" "signer" "serviceRunner" -}}
  {{- if (get $.Values $component).enabled -}}
    {{- $roles = append $roles (dict "component" $component) -}}
  {{- end -}}
{{- end -}}
{{- if and .Values.repostore.enabled .Values.publisher.enabled -}}
  {{- $roles = append $roles (dict "component" "publisher" "podComponent" "repostore") -}}
{{- end -}}
{{- if and .Values.serviceRunner.enabled .Values.serviceRunner.proxy.enabled -}}
  {{- $roles = append $roles (dict "component" "service-runner-proxy") -}}
{{- end -}}
{{- toYaml $roles -}}
{{- end -}}

{{- define "obsr.componentStatus.instances" -}}
{{- $instances := list -}}
{{- range (include "obsr.componentStatus.roles" . | fromYamlArray) -}}
  {{- $role := . -}}
  {{- $podComponent := default .component .podComponent -}}
  {{- if include "obsr.isStorage" $podComponent -}}
    {{- range (get $.Values $podComponent).shards -}}
      {{- $instances = append $instances (merge (dict "shard" (dict "name" .name)) $role) -}}
    {{- end -}}
  {{- else if eq .component "scheduler" -}}
    {{- range $.Values.scheduler.arches -}}
      {{- $instances = append $instances (merge (dict "arch" .) $role) -}}
    {{- end -}}
  {{- else -}}
    {{- $instances = append $instances $role -}}
  {{- end -}}
{{- end -}}
{{- toYaml $instances -}}
{{- end -}}

{{- define "obsr.componentStatus.targets" -}}
{{- $targets := list -}}
{{- $counts := dict -}}
{{- range (include "obsr.componentStatus.instances" . | fromYamlArray) -}}
  {{- $role := include "obsr.componentName" . -}}
  {{- $ordinal := add1 (get $counts $role) -}}
  {{- $_ := set $counts $role $ordinal -}}
  {{- $ctx := merge (dict "root" $) . -}}
  {{- $origin := printf "http://%s.%s.svc:%s" (include "obsr.componentStatus.serviceName" $ctx) $.Release.Namespace (include "obsr.componentStatus.port" $ctx) -}}
  {{- $targets = append $targets (dict "id" (printf "%s-%d" $role $ordinal) "role" $role "origin" $origin) -}}
{{- end -}}
{{- if $targets -}}{{- toJson $targets -}}{{- end -}}
{{- end -}}

{{- define "obsr.componentStatus.port" -}}
{{- ternary "9491" "9490" (eq .component "publisher") -}}
{{- end -}}

{{- define "obsr.componentStatus.portName" -}}
{{- ternary "pub-status" "status" (eq .component "publisher") -}}
{{- end -}}

{{- define "obsr.componentStatus.bind" -}}
{{- printf "0.0.0.0:%s" (include "obsr.componentStatus.port" .) -}}
{{- end -}}

{{- define "obsr.componentStatus.env" -}}
{{- range (get .root.Values .component).extraEnv -}}
  {{- if eq .name "OBSR_COMPONENT_STATUS_BIND" -}}
    {{- fail (printf "%s.extraEnv must not override OBSR_COMPONENT_STATUS_BIND" $.component) -}}
  {{- end -}}
{{- end -}}
- name: OBSR_COMPONENT_STATUS_BIND
  value: {{ include "obsr.componentStatus.bind" . | quote }}
{{- end -}}

{{- define "obsr.componentStatus.containerPort" -}}
- name: {{ include "obsr.componentStatus.portName" . }}
  containerPort: {{ include "obsr.componentStatus.port" . }}
  protocol: TCP
{{- end -}}

{{- define "obsr.componentStatus.serviceName" -}}
{{- $suffix := include "obsr.componentName" . -}}
{{- if .shard -}}
  {{- $suffix = printf "%s-%s" $suffix .shard.name -}}
{{- else if .arch -}}
  {{- $suffix = include "obsr.scheduler.nameSuffix" .arch -}}
{{- end -}}
{{- include "obsr.suffixedName" (dict "root" .root "suffix" (printf "status-%s" $suffix)) -}}
{{- end -}}

{{- define "obsr.componentStatus.service" -}}
{{- $pod := merge (dict "component" (default .component .podComponent)) . -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "obsr.componentStatus.serviceName" . }}
  labels:
    {{- include "obsr.labels" . | nindent 4 }}
spec:
  type: ClusterIP
  # A failed application readiness check is itself reportable status.
  publishNotReadyAddresses: true
  selector:
    {{- include "obsr.selectorLabels" $pod | nindent 4 }}
  ports:
    - name: {{ include "obsr.componentStatus.portName" . }}
      port: {{ include "obsr.componentStatus.port" . }}
      targetPort: {{ include "obsr.componentStatus.portName" . }}
      protocol: TCP
{{- end -}}
