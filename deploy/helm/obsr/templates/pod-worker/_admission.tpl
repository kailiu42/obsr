{{- define "obsr.podWorker.container" -}}
{{- $kube := .root.Values.podWorker.config.kubernetes -}}
{{- $capacity := .root.Values.podWorker.config.capacity -}}
[{{ .container }}].all(c,
  c.name == {{ .phase | mustToJson }} &&
  c.image == {{ include "obsr.image" . | mustToJson }} &&
  c.imagePullPolicy == 'IfNotPresent' &&
  c.command == ['/usr/local/bin/obsr-worker'] && c.workingDir == '/work' &&
  c.args == ['pod', {{ if .build }}(variables.preflight ? 'preflight' : 'build'){{ else }}{{ .phase | mustToJson }}{{ end }}] &&
  {{ if .build -}}
  size(c.env) == {{ ternary 2 1 (not (empty $kube.runtime_class)) }} && c.env[0].name == 'LIBMOUNT_FORCE_MOUNT2' &&
  c.env[0].value == 'always' && !has(c.env[0].valueFrom) &&
  {{ if $kube.runtime_class -}}
  c.env[1].name == 'OBSR_POD_ISOLATION' && c.env[1].value == 'kata' && !has(c.env[1].valueFrom) &&
  {{ end -}}
  {{ else -}}
  (!has(c.env) || size(c.env) == 0) &&
  {{ end -}}
  (!has(c.envFrom) || size(c.envFrom) == 0) &&
  (!has(c.ports) || size(c.ports) == 0) &&
  (!has(c.volumeDevices) || size(c.volumeDevices) == 0) &&
  (!has(c.stdin) || !c.stdin) && (!has(c.stdinOnce) || !c.stdinOnce) && (!has(c.tty) || !c.tty) &&
  !has(c.lifecycle) && !has(c.livenessProbe) && !has(c.readinessProbe) && !has(c.startupProbe) &&
  !has(c.restartPolicy) &&
  c.terminationMessagePolicy == 'File' && c.terminationMessagePath == '/dev/termination-log' &&
  has(c.securityContext.allowPrivilegeEscalation) && !c.securityContext.allowPrivilegeEscalation &&
  (!has(c.securityContext.privileged) || !c.securityContext.privileged) &&
  c.securityContext.readOnlyRootFilesystem &&
  !has(c.securityContext.runAsUser) && !has(c.securityContext.runAsGroup) && !has(c.securityContext.runAsNonRoot) &&
  !has(c.securityContext.seLinuxOptions) && !has(c.securityContext.seccompProfile) && !has(c.securityContext.windowsOptions) &&
  c.securityContext.capabilities.drop == ['ALL'] &&
  {{ if .build -}}
  c.securityContext.capabilities.add == ['SYS_ADMIN', 'SYS_CHROOT', 'CHOWN', 'DAC_OVERRIDE',
    'FOWNER', 'SETUID', 'SETGID', 'FSETID', 'SETFCAP', 'KILL', 'NET_ADMIN'] &&
  {{ else -}}
  (!has(c.securityContext.capabilities.add) || size(c.securityContext.capabilities.add) == 0) &&
  {{ end -}}
  {{ if and .build $kube.apparmor_profile -}}
  c.securityContext.appArmorProfile.type == 'Localhost' &&
  c.securityContext.appArmorProfile.localhostProfile == {{ $kube.apparmor_profile | mustToJson }} &&
  {{ else -}}
  !has(c.securityContext.appArmorProfile) &&
  {{ end -}}
  {{ if and .build (not $kube.runtime_class) -}}
  c.securityContext.procMount == 'Unmasked' &&
  {{ else -}}
  (!has(c.securityContext.procMount) || c.securityContext.procMount == 'Default') &&
  {{ end -}}
  size(c.resources.requests) == 3 && size(c.resources.limits) == 3 &&
  (!has(c.resources.claims) || size(c.resources.claims) == 0) &&
  c.resources.requests['memory'] == c.resources.limits['memory'] &&
  c.resources.limits['memory'] == variables.build.resources.limits['memory'] &&
  c.resources.requests['ephemeral-storage'] == c.resources.limits['ephemeral-storage'] &&
  c.resources.limits['ephemeral-storage'] == variables.build.resources.limits['ephemeral-storage'] &&
  quantity(c.resources.limits['ephemeral-storage']).compareTo(quantity(variables.pod.volumes[0].emptyDir.sizeLimit)) == 0 &&
  (variables.preflight
    ? quantity(c.resources.requests['cpu']).compareTo(quantity('500m')) == 0 &&
      quantity(c.resources.limits['cpu']).compareTo(quantity('1')) == 0 &&
      quantity(c.resources.limits['memory']).compareTo(quantity('512Mi')) == 0 &&
      quantity(c.resources.limits['ephemeral-storage']).compareTo(quantity('1Gi')) == 0
    : quantity(c.resources.requests['cpu']).isGreaterThan(quantity('0')) &&
      !quantity(c.resources.requests['cpu']).isGreaterThan(quantity(c.resources.limits['cpu'])) &&
      !quantity(c.resources.limits['cpu']).isGreaterThan(quantity({{ printf "%dm" (int64 $capacity.cpu_millis) | mustToJson }})) &&
      quantity(c.resources.limits['memory']).isGreaterThan(quantity('0')) &&
      !quantity(c.resources.limits['memory']).isGreaterThan(quantity({{ printf "%dMi" (int64 $capacity.memory) | mustToJson }})) &&
      quantity(c.resources.limits['ephemeral-storage']).isGreaterThan(quantity('0')) &&
      !quantity(c.resources.limits['ephemeral-storage']).isGreaterThan(quantity({{ printf "%dMi" (int64 $capacity.disk) | mustToJson }}))) &&
  size(c.volumeMounts) == {{ ternary 1 3 .build }} &&
  {{ include "obsr.podWorker.mount" (dict "index" 0 "name" "work" "path" "/work" "readOnly" false) }}
  {{- if not .build }} &&
  {{ include "obsr.podWorker.mount" (dict "index" 1 "name" "job" "path" "/job" "readOnly" true) }} &&
  {{ include "obsr.podWorker.mount" (dict "index" 2 "name" "ticket" "path" "/ticket" "readOnly" true) }}
  {{- end }})
{{- end -}}

{{- define "obsr.podWorker.toleration" -}}
[variables.pod.tolerations[{{ . }}]].all(t,
  t.key in ['node.kubernetes.io/not-ready', 'node.kubernetes.io/unreachable'] &&
  t.operator == 'Exists' && t.effect == 'NoExecute' && has(t.tolerationSeconds) && t.tolerationSeconds <= 300)
{{- end -}}

{{- define "obsr.podWorker.nodeExclusion" -}}
[terms[0].matchFields[{{ . }}]].all(f, f.key == 'metadata.name' && f.operator == 'NotIn' && size(f.values) == 1)
{{- end -}}

{{- define "obsr.podWorker.mount" -}}
[c.volumeMounts[{{ .index }}]].all(m,
  m.name == {{ .name | mustToJson }} && m.mountPath == {{ .path | mustToJson }} &&
  {{ if .readOnly }}m.readOnly{{ else }}(!has(m.readOnly) || !m.readOnly){{ end }} &&
  !has(m.subPath) && !has(m.subPathExpr) &&
  (!has(m.mountPropagation) || m.mountPropagation == 'None') &&
  (!has(m.recursiveReadOnly) || m.recursiveReadOnly == 'Disabled'))
{{- end -}}
