{{/* Fixed per-container contracts, shared by the Job template and actual Pod. */}}
{{- define "obsr.serviceRunner.mount" -}}
{{- printf `%s.volumeMounts.exists(m, m.name == %s && m.mountPath == %s &&
    (%s) && (%s) && !has(m.subPathExpr) &&
    (!has(m.mountPropagation) || m.mountPropagation == 'None'))`
    .container (.name | mustToJson) (.path | mustToJson)
    (ternary "has(m.readOnly) && m.readOnly" "!has(m.readOnly) || !m.readOnly" (default false .readOnly))
    (ternary "has(m.subPath) && m.subPath == '.old'" "!has(m.subPath) || m.subPath == ''" (default false .old)) -}}
{{- end -}}

{{- define "obsr.serviceRunner.env" -}}
{{- range $i, $entry := .env -}}
{{- printf "%s.env[%d].name == %s && %s.env[%d].value == %s && " $.container $i ($entry.name | mustToJson) $.container $i ($entry.value | mustToJson) -}}
{{- end -}}
{{- end -}}

{{- define "obsr.serviceRunner.transferEnv" -}}
{{- $values := .root.Values.serviceRunner.sandbox -}}
{{- $bytes := ternary (int64 $values.fileBytes) (int64 939524096) (eq .container "variables.receive") -}}
{{- $env := list (dict "name" "OBSR_TRANSFER_URL" "value" (include "obsr.serviceRunner.transferURL" .root))
    (dict "name" "OBSR_TRANSFER_TICKET" "value" "/ticket/token") -}}
{{- include "obsr.serviceRunner.env" (dict "container" .container "env" $env) -}}
{{- printf `%s.env[2].name == 'OBSR_FILE_BYTES' && %s.env[2].value.matches('^[1-9][0-9]{0,9}$') &&
      int(%s.env[2].value) <= %d &&
      %s.env[3].name == 'OBSR_FILE_COUNT' && %s.env[3].value.matches('^[1-9][0-9]{0,3}$') &&
      int(%s.env[3].value) <= %d &&
      %s.env[4].name == 'OBSR_TRANSFER_CA' && %s.env[4].value == '/trust/ca.crt'`
    .container .container .container $bytes
    .container .container .container (ternary (int $values.fileCount) 4096 (eq .container "variables.receive"))
    .container .container -}}
{{- end -}}
