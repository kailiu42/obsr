{{- define "obsr.podWorker.container" -}}
{{- $kube := .root.Values.podWorker.config.kubernetes -}}
{{- $native := $kube.native -}}
{{- $kata := eq $native.runtime "obsr-scratch-kata" -}}
{{- $env := list -}}
{{- if .build -}}
  {{- $env = append $env (dict "name" "LIBMOUNT_FORCE_MOUNT2" "value" "always") -}}
{{- end -}}
{{- if $kata -}}
  {{- $env = append $env (dict "name" "OBSR_POD_ISOLATION" "value" "kata") -}}
{{- end -}}
{{- $env = append $env (dict "name" "OBSR_POD_ENGINE" "value" "native-rpm") -}}
[{{ .container }}].all(c,
  c.name == {{ if .build }}(variables.preflight ? 'preflight' : 'build'){{ else }}{{ .phase | mustToJson }}{{ end }} &&
  c.image == {{ include "obsr.image" . | mustToJson }} &&
  c.imagePullPolicy == 'IfNotPresent' &&
  c.command == ['/usr/local/bin/obsr-worker'] && c.workingDir == {{ if .build }}'/work'{{ else }}'/'{{ end }} &&
  c.args == ['pod', {{ if .build }}(variables.preflight ? 'preflight' : 'build'){{ else }}{{ .phase | mustToJson }}{{ end }}] &&
  size(c.env) == {{ len $env }} &&
  {{ range $index, $entry := $env -}}
  [c.env[{{ $index }}]].all(e, e.name == {{ $entry.name | mustToJson }} && e.value == {{ $entry.value | mustToJson }} && !has(e.valueFrom)) &&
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
  {{ if and .build (not $kata) -}}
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
  (variables.preflight
    ? quantity(c.resources.requests['cpu']).compareTo(quantity('500m')) == 0 &&
      quantity(c.resources.limits['cpu']).compareTo(quantity('1')) == 0 &&
      quantity(c.resources.limits['memory']).compareTo(quantity('512Mi')) == 0 &&
      quantity(c.resources.limits['ephemeral-storage']).compareTo(quantity('1Gi')) == 0
    : quantity(c.resources.requests['cpu']).compareTo(quantity({{ printf "%dm" (int64 $native.cpu_request_millis) | mustToJson }})) == 0 &&
      quantity(c.resources.limits['cpu']).compareTo(quantity({{ printf "%dm" (int64 $native.cpu_limit_millis) | mustToJson }})) == 0 &&
      quantity(c.resources.limits['memory']).compareTo(quantity({{ printf "%d" (int64 $native.memory_bytes) | mustToJson }})) == 0 &&
      quantity(c.resources.limits['ephemeral-storage']).compareTo(quantity({{ printf "%dMi" (int64 $kube.disk_overhead_mib) | mustToJson }})) == 0) &&
  {{ if .build -}}
  size(c.volumeMounts) == 3 &&
  {{ include "obsr.podWorker.mount" (dict "index" 0 "name" "work" "path" "/work" "readOnly" false) }} &&
  {{ if $kata -}}
  {{ include "obsr.podWorker.mount" (dict "index" 1 "name" "input" "path" "/input" "readOnly" true) }} &&
  {{ else -}}
  (variables.preflight ?
    {{ include "obsr.podWorker.mount" (dict "index" 1 "name" "input" "path" "/input" "readOnly" false) }} :
    {{ include "obsr.podWorker.mount" (dict "index" 1 "name" "input" "path" "/input" "readOnly" true) }}) &&
  {{ end -}}
  {{ include "obsr.podWorker.mount" (dict "index" 2 "name" "output" "path" "/output" "readOnly" false) }}
  {{ else -}}
  size(c.volumeMounts) == 3 &&
  {{ if eq .phase "fetch" -}}
  {{ include "obsr.podWorker.mount" (dict "index" 0 "name" "input" "path" "/input" "readOnly" false) }}
  {{ else -}}
  {{ include "obsr.podWorker.mount" (dict "index" 0 "name" "output" "path" "/output" "readOnly" true) }}
  {{- end }} &&
  {{ include "obsr.podWorker.mount" (dict "index" 1 "name" "job" "path" "/job" "readOnly" true) }} &&
  {{ include "obsr.podWorker.mount" (dict "index" 2 "name" "ticket" "path" "/ticket" "readOnly" true) }}
  {{- end }})
{{- end -}}

{{- define "obsr.podWorker.scratchVolume" -}}
[variables.pod.volumes[{{ .index }}]].all(v,
  v.name == {{ .name | mustToJson }} &&
  v.csi.driver == 'scratch.obsr.build' && v.csi.fsType == 'ext4' &&
  has(v.csi.readOnly) && !v.csi.readOnly && !has(v.csi.nodePublishSecretRef) &&
  size(v.csi.volumeAttributes) == 2 && v.csi.volumeAttributes['role'] == {{ .role | mustToJson }} &&
  v.csi.volumeAttributes['reservationID'].matches('^[a-f0-9]{32}$') &&
  v.csi.volumeAttributes['reservationID'] == variables.pod.volumes[0].csi.volumeAttributes['reservationID'])
{{- end -}}

{{- define "obsr.podWorker.mount" -}}
[c.volumeMounts[{{ .index }}]].all(m,
  m.name == {{ .name | mustToJson }} && m.mountPath == {{ .path | mustToJson }} &&
  {{ if .readOnly }}m.readOnly{{ else }}(!has(m.readOnly) || !m.readOnly){{ end }} &&
  !has(m.subPath) && !has(m.subPathExpr) &&
  (!has(m.mountPropagation) || m.mountPropagation == 'None') &&
  (!has(m.recursiveReadOnly) || m.recursiveReadOnly == 'Disabled'))
{{- end -}}
