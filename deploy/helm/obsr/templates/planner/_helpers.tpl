{{- define "obsr.planner.account" -}}
{{- include "obsr.componentFullname" (dict "root" . "component" "planner") -}}
{{- end -}}

{{- define "obsr.planner.identity" -}}
{{- printf "system:serviceaccount:%s:%s" .Release.Namespace (include "obsr.planner.account" .) -}}
{{- end -}}

{{- define "obsr.planner.audience" -}}obsr.planner.service.v1{{- end -}}

{{- define "obsr.planner.image" -}}
{{- $image := .Values.planner.image -}}
{{- $registry := .Values.global.image.registry -}}
{{- if not (regexMatch `^[a-z0-9][a-z0-9.-]*[.:][a-z0-9][a-z0-9.:-]*$` (first (splitList "/" $registry))) -}}
  {{- fail "planner requires global.image.registry to include a fully qualified registry" -}}
{{- end -}}
{{- printf "%s/obsr-%s@%s" $registry (default "planner" $image.name) $image.digest -}}
{{- end -}}

{{- define "obsr.planner.sandboxLabels" -}}
app.kubernetes.io/name: obsr-planner-task
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "obsr.planner.egressLabels" -}}
{{ include "obsr.planner.sandboxLabels" . }}
obsr.dev/planner-egress: "true"
{{- end -}}

{{- define "obsr.planner.containerSecurity" -}}
c.securityContext.allowPrivilegeEscalation == false &&
c.securityContext.readOnlyRootFilesystem &&
(!has(c.securityContext.privileged) || !c.securityContext.privileged) &&
(!has(c.securityContext.runAsUser) || c.securityContext.runAsUser == 1000) &&
(!has(c.securityContext.runAsGroup) || c.securityContext.runAsGroup == 1000) &&
(!has(c.securityContext.seccompProfile) || c.securityContext.seccompProfile.type == 'RuntimeDefault') &&
c.securityContext.capabilities.drop == ['ALL'] &&
(!has(c.securityContext.capabilities.add) || size(c.securityContext.capabilities.add) == 0) &&
(!has(c.envFrom) || size(c.envFrom) == 0) &&
(!has(c.env) || c.env.all(e, !has(e.valueFrom))) &&
(!has(c.volumeDevices) || size(c.volumeDevices) == 0) &&
(!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) &&
(!has(c.volumeMounts) || c.volumeMounts.all(m,
  !has(m.subPathExpr) && (!has(m.mountPropagation) || m.mountPropagation == 'None')))
{{- end -}}

{{- define "obsr.planner.validate" -}}
{{- $planner := .Values.planner -}}
{{- if not (semverCompare ">=1.34.0-0" .Capabilities.KubeVersion.Version) -}}
  {{- fail "planner requires Kubernetes 1.34 or later" -}}
{{- end -}}
{{- if or (has $planner.namespace (list .Release.Namespace "default" "kube-system" "kube-public" "kube-node-lease"))
  (and .Values.serviceRunner.enabled (eq $planner.namespace .Values.serviceRunner.sandbox.namespace))
  (and .Values.podWorker.enabled (eq $planner.namespace .Values.podWorker.config.kubernetes.namespace))
  (and .Values.cachestore.enabled (eq $planner.namespace .Values.cachestore.fetchSupervisor.namespace)) -}}
  {{- fail "planner.namespace must be a dedicated sandbox namespace" -}}
{{- end -}}
{{- if not (and .Values.networkPolicy.enabled .Values.rbac.create) -}}
  {{- fail "planner requires networkPolicy.enabled and rbac.create" -}}
{{- end -}}
{{- if not (and .Values.srcstore.enabled .Values.cachestore.enabled) -}}
  {{- fail "planner requires srcstore.enabled and cachestore.enabled" -}}
{{- end -}}
{{- if and .Values.networkPolicy.egress.enabled (not $planner.controllerEgress) -}}
  {{- fail "planner.controllerEgress must allow PostgreSQL, the Kubernetes API, and DNS when controller egress is restricted" -}}
{{- end -}}
{{- if $planner.egress.enabled -}}
  {{- $runner := .Values.serviceRunner -}}
  {{- if not (and $runner.enabled $runner.proxy.enabled $runner.layerSync.enabled) -}}
    {{- fail "planner.egress.enabled requires serviceRunner.layerSync with its enabled egress proxy" -}}
  {{- end -}}
  {{- if eq $planner.transfer.clusterIP $runner.proxy.clusterIP -}}
    {{- fail "planner transfer and egress proxy Service IPs must be distinct" -}}
  {{- end -}}
  {{- if le (int64 $planner.egress.lifetimeSeconds) (int64 $planner.deadlineSeconds) -}}
    {{- fail "planner.egress.lifetimeSeconds must exceed planner.deadlineSeconds" -}}
  {{- end -}}
  {{- if gt (int64 $planner.fetch.fileLimit) (int64 $planner.fetch.totalLimit) -}}
    {{- fail "planner.fetch.fileLimit must not exceed planner.fetch.totalLimit" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
