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

{{- define "obsr.componentStatus.service" -}}
{{- $suffix := include "obsr.componentName" . -}}
{{- if .shard -}}
  {{- $suffix = printf "%s-%s" $suffix .shard.name -}}
{{- else if .arch -}}
  {{- $suffix = include "obsr.scheduler.nameSuffix" .arch -}}
{{- end -}}
{{- $pod := merge (dict "component" (default .component .podComponent)) . -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "obsr.suffixedName" (dict "root" .root "suffix" (printf "status-%s" $suffix)) }}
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
