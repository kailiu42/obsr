#!/usr/bin/env bash
# Sourced by obsr-kind.sh; keep smoke resources and traps scoped to this subshell.
check_environment() (
    set +x
    set -euo pipefail
    : "${domain:?}" "${issuer:?}" "${state:?}" "${here:?}" "${app_release:?}"
    : "${POSTGRES_IMAGE:?}" "${VALKEY_IMAGE:?}" "${CHECK_CURL_IMAGE:?}" "${CHECK_FS_IMAGE:?}"
    : "${OBSR_WORKER_SECRET:?}" "${OBSR_CI_SECRET:?}"
    : "${OBSR_WEBUI_SECRET:?}" "${OBSR_ADMIN_PASSWORD:?}" "${OBSR_ALICE_PASSWORD:?}" "${OBSR_BOB_PASSWORD:?}"

    local namespace='' probe='' claim='' signer_probe=''
    local issuer_host=${issuer#https://}
    issuer_host=${issuer_host%%:*}
    local gateway_host=rke2-traefik.kube-system.svc.cluster.local
    local gateway_ip discovery="$issuer/.well-known/openid-configuration"
    local oidc="$issuer/protocol/openid-connect"
    local ui="https://build.$domain:8443/ui-api/v1" source_url="https://api.$domain:8443/source"
    local callback="$ui/auth/callback" tmp='' deployed
    local tool

    check_fail() {
        printf 'Smoke: %s\n' "$*" >&2
        exit 1
    }

    # Invoked by the EXIT trap once the smoke resources begin provisioning.
    # shellcheck disable=SC2317,SC2329
    check_cleanup() {
        local status=$?
        trap - EXIT
        if [[ -n $tmp ]]; then
            rm -rf -- "$tmp" || status=1
        fi
        if [[ -n $probe ]]; then
            k -n obsr-deps delete "$probe" --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        if [[ -n $signer_probe ]]; then
            k -n obsr delete "$signer_probe" --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        if [[ -n $claim ]]; then
            k -n obsr-deps delete "$claim" --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        if [[ -n $namespace ]]; then
            k delete namespace "$namespace" --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        exit "$status"
    }

    check_host_curl() {
        curl --disable --noproxy '*' --silent --show-error --fail \
            --connect-timeout 5 --max-time 15 --cacert "$state/ca.crt" \
            --connect-to "$issuer_host:8443:127.0.0.1:8443" \
            --connect-to "api.$domain:8443:127.0.0.1:8443" \
            --connect-to "build.$domain:8443:127.0.0.1:8443" "$@"
    }

    check_probe_curl() {
        k -n obsr-deps exec -i "$probe" -c curl -- sh -ec '
            cat > /tmp/obsr-dev-ca.crt
            exec curl --disable --noproxy "*" --silent --show-error --fail \
                --connect-timeout 5 --max-time 15 --cacert /tmp/obsr-dev-ca.crt "$@"
        ' sh --connect-to "$1:8443:$gateway_host:8443" "${@:2}" < "$state/ca.crt"
    }

    check_client_ip() {
        local selector=app.kubernetes.io/instance=obsr,app.kubernetes.io/component=api
        local host_id probe_id probe_ip api_ip proxies status attempt ips host_ip observed
        host_id=$(openssl rand -hex 16)
        probe_id=$(openssl rand -hex 16)
        probe_ip=$(k -n obsr-deps get "$probe" -o jsonpath='{.status.podIP}')
        proxies=$(k -n kube-system get pods -l app.kubernetes.io/name=rke2-traefik \
            -o jsonpath='{.items[*].status.podIP}')
        [[ -n $probe_ip && -n $proxies ]] || check_fail 'missing probe or Traefik Pod IP'

        status=$(check_host_curl --no-fail -o /dev/null -w '%{http_code}' \
            -H "X-Request-Id: $host_id" -H 'X-Forwarded-For: 203.0.113.7' "$source_url")
        [[ $status == 401 ]] || check_fail "expected host /source 401, got $status"
        status=$(check_probe_curl "api.$domain" --no-fail -o /dev/null -w '%{http_code}' \
            -H "X-Request-Id: $probe_id" -H 'X-Forwarded-For: 203.0.113.8' "$source_url")
        [[ $status == 401 ]] || check_fail "expected in-cluster /source 401, got $status"

        # Requests can land on different replicas. Keep only the two audit records.
        for attempt in {1..5}; do
            ips=$(k -n obsr logs -l "$selector" --tail=-1 --since=5m |
                jq -Rn -r --arg host "$host_id" --arg probe "$probe_id" '
                    [inputs | fromjson? | select(.target == "obsr_api::audit") | .fields
                     | select(.request_id == $host or .request_id == $probe)
                     | {key: .request_id, value: (.client_ip | strings
                        | capture("^Some\\((?<ip>[0-9a-fA-F:.]+)\\)$").ip)}]
                    | from_entries | select(.[$host] and .[$probe])
                    | [.[$host], .[$probe]] | @tsv') || check_fail 'cannot read API audit logs'
            [[ -z $ips && $attempt -lt 5 ]] || break
            sleep 1
        done
        [[ -n $ips ]] || check_fail 'missing client IPs in API audit logs'
        read -r host_ip observed <<<"$ips"
        [[ $observed == "$probe_ip" ]] || check_fail "expected probe IP $probe_ip, got $observed"
        [[ $host_ip != 203.0.113.7 && $host_ip != "$probe_ip" && " $proxies " != *" $host_ip "* ]] ||
            check_fail "unexpected host client IP $host_ip"

        api_ip=$(k -n obsr get pods -l "$selector" -o json |
            jq -er 'first(.items[] | select(.metadata.deletionTimestamp == null)
                | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
                | .status.podIP)') || check_fail 'no ready API Pod'
        check_blocked obsr-deps "$probe" "http://$api_ip:8080/" 1
        printf '  ok API client IP: host -> %s, in-cluster -> %s; forged X-Forwarded-For ignored; direct API access blocked\n' \
            "$host_ip" "$observed"
    }

    check_blocked() {
        local ns=$1 pod=$2 url=$3 attempts=$4 result
        result=$(k -n "$ns" exec -i "$pod" -c curl -- sh -s -- "$url" "$attempts" <<'SH'
attempt=0
while :; do
    status=0
    time=$(curl --disable --noproxy "*" --silent --output /dev/null --write-out "%{time_connect}" \
        --connect-timeout 2 --max-time 3 "$1") || status=$?
    attempt=$((attempt + 1))
    # Pod Ready does not mean the CNI has programmed its policy yet.
    [ "$status:$time" != 28:0.000000 ] && [ "$attempt" -lt "$2" ] || break
    sleep 1
done
printf "%s:%s\n" "$status" "$time"
SH
        ) || check_fail "could not probe $url from $ns/$pod"
        [[ $result == 28:0.000000 ]] ||
            check_fail "$url must time out before connecting from $ns/$pod (curl exit:connect time = $result)"
    }

    check_signer_api_egress() {
        local expected actual api_ip status
        expected=$(signer_api_policy | jq -eS '.spec') ||
            check_fail 'cannot generate signer API egress from current Kubernetes endpoints'
        actual=$(k -n obsr get networkpolicy/obsr-kind-signer-kube-api -o json | jq -eS '
            .spec | if all(.egress[]?.to[]? | .ipBlock // empty;
                (has("except") | not) and
                (.cidr | if contains(":") then endswith("/128") else endswith("/32") end))
            then . else error("signer API egress requires host CIDRs without exceptions") end
        ') || check_fail 'cannot read a valid signer API egress policy; rerun deploy'
        [[ $actual == "$expected" ]] ||
            check_fail 'signer API egress policy differs from current Kubernetes endpoints; rerun deploy'

        signer_probe=$(k -n obsr create -f - -o name <<YAML
apiVersion: v1
kind: Pod
metadata:
  generateName: signer-egress-
  labels:
    app.kubernetes.io/instance: $app_release
    app.kubernetes.io/part-of: obsr
    app.kubernetes.io/component: signer-key
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 100
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: curl
      image: $CHECK_CURL_IMAGE
      command: [sleep, "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
      volumeMounts:
        - {name: kube-ca, mountPath: /check/kube, readOnly: true}
  volumes:
    - name: kube-ca
      configMap:
        name: kube-root-ca.crt
YAML
        ) || check_fail 'could not create signer egress probe'
        k -n obsr wait --for=condition=Ready "$signer_probe" --timeout=90s ||
            check_fail 'signer egress probe is not ready'

        api_ip=$(jq -r '.egress[0].to[0].ipBlock.cidr | split("/")[0]' <<<"$expected")
        if [[ $api_ip == *:* ]]; then
            api_ip="[$api_ip]"
        fi
        # Kindnet also evaluates Pod egress to the local node. Wait for the
        # deny before testing the allow, so unprogrammed policy cannot pass.
        check_blocked obsr "$signer_probe" "https://$api_ip:10250/" 8
        status=$(k -n obsr exec -i "$signer_probe" -c curl -- sh -s <<'SH'
attempt=1
while :; do
    if status=$(curl --disable --noproxy "*" --silent --show-error --output /dev/null \
        --write-out "%{http_code}" --connect-timeout 2 --max-time 3 \
        --cacert /check/kube/ca.crt https://kubernetes.default.svc/livez); then
        printf '%s\n' "$status"
        exit 0
    fi
    [ "$attempt" -lt 8 ] || exit 1
    attempt=$((attempt + 1))
    sleep 1
done
SH
        ) || check_fail 'signer probe cannot reach the Kubernetes API over verified TLS'
        [[ $status =~ ^[1-5][0-9]{2}$ ]] ||
            check_fail "signer probe did not receive an HTTP response from the Kubernetes API ($status)"
        printf '  ok signer API egress: verified TLS (HTTP %s); kubelet TCP/10250 blocked\n' "$status"
    }

    # Keep redirect URLs (including authorization codes) out of argv.
    login_curl() {
        local url=$1
        shift
        [[ $url != *[[:space:]\"\\]* ]] || return 1
        printf 'url = "%s"\n' "$url" |
            check_host_curl --globoff --config - --cookie "$jar" --cookie-jar "$jar" "$@" 2>/dev/null
    }

    login_form() {
        local page=$1 expected=$2 action
        action=$(sed -n '/id="kc-form-login"/s/.* action="\([^"]*\)".*/\1/p' <<<"$page")
        action=${action//&amp;/\&}
        [[ $action == "$issuer/login-actions/authenticate?"* && $action != *[[:space:]\"\\]* ]] ||
            check_fail "unexpected login form for $user"
        printf 'url = "%s"\n' "$action" >"$tmp/action"
        location=$(printf '%s' "$password" |
            check_host_curl --globoff --config "$tmp/action" --cookie "$jar" --cookie-jar "$jar" \
                --data "username=$user" --data-urlencode 'password@-' \
                --output "$tmp/page" --write-out '%{redirect_url}' 2>/dev/null) ||
            check_fail "login failed for $user"
        [[ $location == "$expected"* && $location != *error=* ]] ||
            check_fail "unexpected login redirect for $user"
    }

    check_session() {
        local user=$1 password=$2 jar="$tmp/session-$1" location page
        location=$(login_curl "$ui/auth/login" -o /dev/null -w '%{redirect_url}') ||
            check_fail "could not start browser login for $user"
        [[ $location == "$oidc/auth?"* ]] || check_fail 'unexpected browser authorization endpoint'
        page=$(login_curl "$location") || check_fail 'could not load browser login form'
        login_form "$page" "$callback?"
        location=$(login_curl "$location" -o /dev/null -w '%{redirect_url}') ||
            check_fail "browser callback failed for $user"
        [[ -n $location && $location != *login_error* ]] || check_fail "browser login failed for $user"
        login_curl "$ui/session" | jq -e --arg user "$user" '
            .user.login == $user and
            (.user.global_roles | arrays | (index("Admin") != null) == ($user == "admin"))
        ' >/dev/null 2>&1 || check_fail "unexpected browser session or roles for $user"
        printf '  ok browser session and global roles for %s\n' "$user"
    }

    check_user() {
        local user=$1 password=$2 jar="$tmp/oidc-$1" location page
        local verifier challenge request_state nonce code tokens
        verifier=$(openssl rand -hex 32)
        challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary |
            openssl base64 -A | tr '/+' '_-' | tr -d '=')
        request_state=$(openssl rand -hex 32)
        nonce=$(openssl rand -hex 32)
        page=$(login_curl "$oidc/auth" "${auth[@]}" --data "state=$request_state" \
            --data "nonce=$nonce" --data "code_challenge=$challenge") ||
            check_fail "authorization failed for $user"
        login_form "$page" "$callback?"
        local query="&${location#*\?}&"
        [[ $query == *"&state=$request_state&"* && $query == *"&iss=$encoded_issuer&"* &&
            $OBSR_WEBUI_SECRET =~ ^[[:xdigit:]]+$ && $query =~ \&code=([a-zA-Z0-9._~-]+)\& ]] ||
            check_fail "invalid authorization response or client configuration for $user"
        code=${BASH_REMATCH[1]}
        tokens=$(printf 'data = "client_secret=%s&code=%s&code_verifier=%s"\n' \
            "$OBSR_WEBUI_SECRET" "$code" "$verifier" |
            check_host_curl --config - --data grant_type=authorization_code --data client_id=obsr-webui \
                --data-urlencode "redirect_uri=$callback" "$oidc/token" 2>/dev/null) ||
            check_fail "code exchange failed for $user"
        check_tokens "$user" "$tokens" obsr-webui "$nonce" || check_fail "unexpected token claims for $user"
        printf '  ok S256 login and token claims for %s\n' "$user"
        check_source "$user" "$tokens"
    }

    check_tokens() {
        jq -e --arg issuer "$issuer" --arg user "$1" --arg client "$3" --arg nonce "${4:-}" '
            def claims:
                split(".") | select(length == 3) | .[1]
                | gsub("-"; "+") | gsub("_"; "/")
                | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d | fromjson;
            def audience($a): [.aud] | flatten | index($a) != null;
            (.access_token | claims) as $access
            | ($access | .iss == $issuer and (.sub | strings | length > 0)
              and .azp == $client and audience("obsr-api")
              and .preferred_username == $user and (.name | strings | length > 0)
              and .email == ($user + "@example.test") and .email_verified == true
              and (.groups | arrays | index(if $user == "admin" then "obsr-admins" else "obsr-users" end) != null)
              and (.scope | split(" ") | contains(["openid", "profile", "email"])))
            and if $client == "obsr-osc" then
                (.scope | split(" ") | index("openid") != null and index("offline_access") != null)
                and (.refresh_token | claims | .typ == "Offline" and .azp == $client)
            else
                (.id_token | claims | .sub == $access.sub and audience($client) and .nonce == $nonce)
            end
        ' <<<"$2" >/dev/null 2>&1
    }

    check_source() {
        local user=$1 tokens=$2 status
        if [[ -n $deployed ]]; then
            status=$(jq -er '.access_token | select(test("^[A-Za-z0-9._-]+$"))
                | "header = \"Authorization: Bearer \(.)\""' <<<"$tokens" 2>/dev/null |
                check_host_curl --config - -o "$tmp/source" -w '%{http_code}' "$source_url" 2>/dev/null) ||
                check_fail "authenticated /source failed for $user ($status)"
            [[ $status == 200 ]] || check_fail "unexpected /source status for $user ($status)"
            awk '/^[[:space:]]*$/ {next}
                {sub(/^[[:space:]]*<\?xml[^>]*>/, ""); if (/^[[:space:]]*$/) next
                 directory = /^[[:space:]]*<directory([[:space:]\/>]|$)/; exit}
                END {exit !directory}' "$tmp/source" ||
                check_fail "expected /source directory for $user"
            printf '  ok /source 200 for %s\n' "$user"
        fi
    }

    # Follow only Keycloak redirects, including the redirect after consent.
    device_page() {
        local hop
        for ((hop = 0; hop < 6; hop++)); do
            [[ -n $location ]] || return 0
            [[ $location == "$issuer/"* ]] || check_fail "unexpected device redirect for $user"
            location=$(login_curl "$location" -o "$tmp/page" -w '%{redirect_url}') ||
                check_fail "device verification failed for $user"
        done
        check_fail "too many device redirects for $user"
    }

    check_device_login() {
        local user=$1 password=$2 jar="$tmp/device-$1" location request interval action code consent
        local tokens attempt status refresh valid=true
        request=$(check_host_curl --data client_id=obsr-osc --data-urlencode 'scope=openid offline_access' \
            "$oidc/auth/device") || check_fail "osc device authorization failed for $user"
        location=$(jq -er '.verification_uri_complete' <<<"$request")
        [[ $location == "$issuer/device?"* ]] || check_fail "unexpected device URL for $user"
        interval=$(jq -er '.interval // 5' <<<"$request")
        [[ $interval =~ ^[1-9][0-9]?$ ]] || check_fail 'invalid device polling interval'
        code=$(jq -er '.device_code | strings | select(length > 0)' <<<"$request") ||
            check_fail 'missing device code'
        device_page
        login_form "$(<"$tmp/page")" ""
        device_page
        if grep -q 'name="accept"' "$tmp/page"; then
            action=$(sed -n '/<form /s/.* action="\([^"]*\/login-actions\/consent[^"]*\)".*/\1/p' "$tmp/page")
            action=${action//&amp;/\&}
            if [[ $action == /realms/obsr/login-actions/consent* ]]; then
                action="$issuer/${action#/realms/obsr/}"
            fi
            [[ $action == "$issuer/login-actions/consent"* ]] || check_fail "unexpected consent URL for $user"
            consent=$(sed -n '/name="code"/s/.* value="\([^"]*\)".*/\1/p' "$tmp/page")
            [[ $consent =~ ^[a-zA-Z0-9._~-]+$ && $action != *[[:space:]\"\\]* ]] ||
                check_fail "unexpected consent form for $user"
            location=$(printf 'url = "%s"\ndata = "code=%s&accept=Yes"\n' "$action" "$consent" |
                check_host_curl --globoff --config - --cookie "$jar" --cookie-jar "$jar" \
                    -o "$tmp/page" -w '%{redirect_url}' 2>/dev/null) ||
                check_fail "device consent failed for $user"
            device_page
        fi
        grep -q 'Device Login Successful' "$tmp/page" || check_fail "device login failed for $user"

        for attempt in {1..5}; do
            sleep "$interval"
            tokens=$(printf '%s' "$code" | check_host_curl --no-fail --data client_id=obsr-osc \
                --data grant_type=urn:ietf:params:oauth:grant-type:device_code \
                --data-urlencode 'device_code@-' "$oidc/token" 2>/dev/null) ||
                check_fail "device token request failed for $user"
            case $(jq -r '.error // empty' <<<"$tokens" 2>/dev/null) in
                '') break ;;
                authorization_pending) ;;
                slow_down) interval=$((interval + 5)) ;;
                *) check_fail "device grant rejected for $user" ;;
            esac
        done
        refresh=$(jq -er '.refresh_token | strings | select(length > 0)' <<<"$tokens" 2>/dev/null) ||
            check_fail "no device refresh token for $user after $attempt attempts"
        check_tokens "$user" "$tokens" obsr-osc || valid=false
        if [[ $valid == true ]]; then
            (check_source "$user" "$tokens") || valid=false
        fi
        status=$(printf '%s' "$refresh" | check_host_curl --data client_id=obsr-osc \
            --data token_type_hint=refresh_token --data-urlencode 'token@-' \
            -o /dev/null -w '%{http_code}' "$oidc/revoke" 2>/dev/null) ||
            check_fail "device revocation failed for $user"
        [[ $status == 200 ]] || check_fail "unexpected device revocation status for $user"
        printf '%s' "$refresh" | check_host_curl --no-fail --data client_id=obsr-osc \
            --data grant_type=refresh_token --data-urlencode 'refresh_token@-' "$oidc/token" 2>/dev/null |
            jq -e '.error == "invalid_grant"' >/dev/null 2>&1 ||
            check_fail "revoked refresh token did not return invalid_grant for $user"
        [[ $valid == true ]] || check_fail "unexpected osc token claims or API response for $user"
        printf '  ok osc device login with offline refresh token for %s\n' "$user"
    }

    check_client_claim() {
        local client=$1 secret=$2 key=$3 value=$4
        printf '%s' "$secret" |
            check_host_curl --data grant_type=client_credentials --data "client_id=$client" \
                --data-urlencode 'client_secret@-' "$oidc/token" |
            jq -e --arg issuer "$issuer" --arg client "$client" --arg key "$key" --arg value "$value" '
                .access_token | split(".") | select(length == 3) | .[1]
                | gsub("-"; "+") | gsub("_"; "/")
                | . + ("=" * ((4 - (length % 4)) % 4))
                | @base64d | fromjson
                | .iss == $issuer and .azp == $client
                  and ([.aud] | flatten | index("obsr-api") != null)
                  and (.[$key] | arrays | index($value) != null)
            ' >/dev/null 2>&1
    }

    for tool in curl jq openssl; do
        command -v "$tool" >/dev/null || check_fail "$tool is required"
    done
    [[ -r $state/ca.crt ]] || check_fail 'development CA is missing; run up first'

    k -n obsr-deps wait --for=condition=Ready cluster.postgresql.cnpg.io/obsr-pg --timeout=120s ||
        check_fail 'CloudNativePG cluster obsr-pg is not Ready'
    k -n obsr-deps rollout status deployment/obsr-valkey --timeout=120s ||
        check_fail 'Valkey deployment is not ready'
    k -n obsr-deps rollout status deployment/obsr-keycloak --timeout=120s ||
        check_fail 'Keycloak deployment is not ready'
    k wait --for=condition=Accepted gatewayclass/obsr --timeout=120s ||
        check_fail 'GatewayClass obsr is not Accepted'
    k -n kube-system wait --for=condition=Programmed gateway/obsr --timeout=120s ||
        check_fail 'Gateway kube-system/obsr is not Programmed'
    k -n obsr-deps wait \
        --for='jsonpath={.status.parents[?(@.parentRef.name=="obsr")].conditions[?(@.type=="Accepted")].status}=True' \
        httproute/obsr-keycloak --timeout=120s ||
        check_fail 'Keycloak HTTPRoute is not Accepted by Gateway obsr'
    printf '  ok GatewayClass, Gateway and Keycloak HTTPRoute\n'

    local provisioner
    provisioner=$(k get storageclass/standard -o jsonpath='{.provisioner}') ||
        check_fail 'could not find the standard StorageClass'
    [[ $provisioner == rancher.io/local-path ]] ||
        check_fail 'standard StorageClass is not backed by local-path'
    trap check_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    tmp=$(mktemp -d "$state/check.XXXXXX")
    k -n obsr-deps logs deployment/obsr-keycloak >"$tmp/keycloak.log" ||
        check_fail 'cannot read Keycloak logs'
    if grep -q 'Referenced client scope' "$tmp/keycloak.log"; then
        check_fail 'Keycloak ignored a referenced client scope'
    fi
    printf '  ok Keycloak imported client scopes\n'
    namespace=$(k create -f - -o jsonpath='{.metadata.name}' <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  generateName: obsr-check-
YAML
    ) || check_fail 'could not create a disposable smoke namespace'
    claim=$(k -n obsr-deps create -f - -o name <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $namespace
spec:
  storageClassName: standard
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 8Mi
YAML
    ) || check_fail 'could not create a local-path smoke claim'
    probe=$(k -n obsr-deps create -f - -o name <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $namespace
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
    - name: postgres
      image: $POSTGRES_IMAGE
      command: [sleep, "3600"]
      volumeMounts:
        - {name: postgres-app, mountPath: /check/app, readOnly: true}
        - {name: postgres-ca, mountPath: /check/ca, readOnly: true}
    - name: valkey
      image: $VALKEY_IMAGE
      command: [sleep, "3600"]
      volumeMounts:
        - {name: valkey-auth, mountPath: /check/valkey, readOnly: true}
    - name: fs
      image: $CHECK_FS_IMAGE
      command: [sleep, "3600"]
      volumeMounts:
        - {name: local-path, mountPath: /check/storage}
    - name: curl
      image: $CHECK_CURL_IMAGE
      command: [sleep, "3600"]
  volumes:
    - name: postgres-app
      secret:
        secretName: obsr-pg-app
        items:
          - {key: username, path: username}
          - {key: password, path: password}
    - name: postgres-ca
      secret:
        secretName: obsr-pg-ca
        items:
          - {key: ca.crt, path: ca.crt}
    - name: valkey-auth
      secret:
        secretName: obsr-valkey
        items:
          - {key: password, path: password}
    - name: local-path
      persistentVolumeClaim:
        claimName: $namespace
YAML
    ) || check_fail 'could not create dependency smoke clients'
    k -n obsr-deps wait --for=condition=Ready "$probe" --timeout=180s ||
        check_fail 'dependency smoke clients are not ready (check image pulls, Secret mounts and PVC binding)'

    k -n obsr-deps exec -i "$probe" -c postgres -- sh -es \
        <<'SH' || check_fail 'PostgreSQL authenticated SELECT version() with verify-full failed'
PGUSER=$(cat /check/app/username)
PGPASSWORD=$(cat /check/app/password)
PGHOST=obsr-pg-rw.obsr-deps.svc.cluster.local
PGDATABASE=obsr
PGCONNECT_TIMEOUT=5
PGSSLMODE=verify-full
PGSSLROOTCERT=/check/ca/ca.crt
export PGUSER PGPASSWORD PGHOST PGDATABASE PGCONNECT_TIMEOUT PGSSLMODE PGSSLROOTCERT
version=$(psql -X -w -Atq -v ON_ERROR_STOP=1 -c "SELECT version()")
case "$version" in PostgreSQL\ *) ;; *) exit 1 ;; esac
SH
    printf '  ok CloudNativePG authenticated SELECT version() with verify-full\n'

    k -n obsr-deps exec -i "$probe" -c valkey -- sh -es \
        <<'SH' || check_fail 'Valkey did not reject anonymous PING and return authenticated PONG'
ping() { valkey-cli --raw -t 5 -h obsr-valkey.obsr-deps.svc.cluster.local PING; }
unauthenticated=$(ping)
case "$unauthenticated" in NOAUTH\ *) ;; *) exit 1 ;; esac
VALKEYCLI_AUTH=$(cat /check/valkey/password)
export VALKEYCLI_AUTH
[ "$(ping)" = PONG ]
SH
    printf '  ok Valkey authentication and PING\n'

    k -n obsr-deps exec -i "$probe" -c fs -- sh -es \
        <<'SH' || check_fail 'local-path mount failed hard link, atomic rename or symbolic link checks'
cd /check/storage
printf old > current
exec 3< current
printf new > next
ln next hard
[ "$(stat -c %i next)" = "$(stat -c %i hard)" ]
mv -f next current
[ ! -e next ]
[ "$(stat -c %i current)" = "$(stat -c %i hard)" ]
[ "$(cat <&3)" = old ]
ln -s current link
[ -L link ] && [ "$(cat link)" = new ]
SH
    printf '  ok local-path PVC hard link, atomic rename and symbolic link\n'

    check_host_curl "$discovery" |
        jq -e --arg issuer "$issuer" '
            .issuer == $issuer
            and .authorization_endpoint == ($issuer + "/protocol/openid-connect/auth")
            and .token_endpoint == ($issuer + "/protocol/openid-connect/token")
            and .device_authorization_endpoint == ($issuer + "/protocol/openid-connect/auth/device")
        ' >/dev/null ||
        check_fail 'host TLS discovery does not advertise the expected issuer and endpoints'
    gateway_ip=$(k -n kube-system get svc rke2-traefik -o jsonpath='{.spec.clusterIP}') ||
        check_fail 'could not find the Traefik Service address'
    k -n obsr-deps exec -i "$probe" -c fs -- sh -es -- "$issuer_host." "$gateway_ip" \
        <<'SH' || check_fail 'in-cluster DNS does not resolve the issuer to the Traefik Service'
nslookup "$1" | awk -v ip="$2" '$NF == ip { found = 1 } END { exit !found }'
SH
    # curl special-cases .localhost as loopback. Connect to Traefik without
    # changing the URL, TLS server name, or name checked against the certificate.
    check_probe_curl "$issuer_host" "$discovery" |
        jq -e --arg issuer "$issuer" '.issuer == $issuer' >/dev/null ||
        check_fail 'in-cluster TLS discovery does not advertise the expected issuer'
    printf '  ok matching host and in-cluster OIDC discovery over verified TLS\n'

    check_client_claim obsr-worker-default "$OBSR_WORKER_SECRET" roles obsr-worker ||
        check_fail 'worker client credentials failed or access token lacks the OBSR audience and worker role'
    check_client_claim obsr-ci "$OBSR_CI_SECRET" groups obsr-bots ||
        check_fail 'CI client credentials failed or access token lacks the OBSR audience and bots group'
    printf '  ok worker and CI token claims\n'

    local rejected encoded_issuer status
    encoded_issuer=$(jq -nr --arg issuer "$issuer" '$issuer | @uri')
    local -a auth=(
        --get --data client_id=obsr-webui --data response_type=code --data-urlencode 'scope=openid profile email'
        --data-urlencode "redirect_uri=$callback" --data code_challenge_method=S256
    )
    # At the authorization endpoint, the challenge is required. The verifier
    # is presented only after interactive login at the token endpoint.
    rejected=$(check_host_curl "${auth[@]}" --output /dev/null --write-out '%{redirect_url}' "$oidc/auth") ||
        check_fail 'could not check rejection of authorization without a PKCE challenge'
    [[ $rejected == "$callback?"*error=invalid_request* && $rejected == *code_challenge* ]] ||
        check_fail 'Web UI authorization without a PKCE challenge was not rejected'
    printf '  ok Web UI authorization requires PKCE\n'

    deployed=$(k -n obsr get deployment/obsr-api --ignore-not-found -o name) ||
        check_fail 'cannot determine API deployment status'
    if [[ -n $deployed ]]; then
        k -n obsr rollout status deployment/obsr-api --timeout=180s || check_fail 'API is not ready'
        status=$(check_host_curl --no-fail -D "$tmp/headers" -o /dev/null -w '%{http_code}' "$source_url") ||
            check_fail 'anonymous /source request failed'
        [[ $status == 401 ]] || check_fail "expected anonymous /source 401, got $status"
        grep -Eiq '^www-authenticate:[[:space:]]+Bearer .*resource_metadata=' "$tmp/headers" ||
            check_fail 'expected /source 401 with Bearer resource metadata'
        printf '  ok anonymous /source 401 with Bearer challenge\n'
        check_client_ip
    else
        printf '  skip authenticated API smoke: obsr/obsr-api is not deployed (run deploy first)\n'
    fi
    local signer_deployed
    signer_deployed=$(k -n obsr get deployment/obsr-signer --ignore-not-found -o name) ||
        check_fail 'cannot determine signer deployment status'
    if [[ -n $signer_deployed ]]; then
        check_signer_api_egress
    else
        printf '  skip signer API egress smoke: obsr/obsr-signer is not deployed\n'
    fi
    check_user admin "$OBSR_ADMIN_PASSWORD"
    check_user alice "$OBSR_ALICE_PASSWORD"
    check_user bob "$OBSR_BOB_PASSWORD"
    check_device_login admin "$OBSR_ADMIN_PASSWORD"
    check_device_login alice "$OBSR_ALICE_PASSWORD"
    check_device_login bob "$OBSR_BOB_PASSWORD"
    if [[ -n $deployed ]]; then
        check_session admin "$OBSR_ADMIN_PASSWORD"
        check_session alice "$OBSR_ALICE_PASSWORD"
    fi

    local policy_host="$namespace.$domain"
    k label namespace "$namespace" obsr.dev/gateway-access=true >/dev/null
    h -n "$namespace" install obsr-check "$here/../helm/obsr" \
        --values "$here/values-dev.yaml" \
        --set api.enabled=true --set api.replicas=0 --set webui.enabled=false \
        --set migrations.enabled=false --set signer.enabled=false \
        --set-string "routing.hosts.api=$policy_host" \
        --set routing.routes.uiApi=null \
        --set routing.routes.api.component=api --set routing.routes.api.kind=http \
        --set routing.routes.api.host=api --set routing.routes.api.backend.port=8080 \
        --set networkPolicy.allow.api.gateway=true --set 'networkPolicy.allow.api.ports={8080}' >/dev/null ||
        check_fail 'could not install the chart for the NetworkPolicy smoke check'
    local variant label
    for variant in selected control; do
        label=obsr-check
        [[ $variant == selected ]] || label=obsr-check-control
        k -n "$namespace" create -f - >/dev/null <<YAML || check_fail "could not create $variant NetworkPolicy target"
apiVersion: v1
kind: Pod
metadata:
  name: $variant
  labels:
    app.kubernetes.io/instance: $label
    app.kubernetes.io/part-of: obsr
    app.kubernetes.io/component: api
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
    - name: http
      image: $CHECK_FS_IMAGE
      command: [sh, -ec, 'mkdir /tmp/check; printf ready > /tmp/check/index.html; exec httpd -f -p 8080 -h /tmp/check']
      ports: [{name: http, containerPort: 8080}]
      readinessProbe:
        httpGet: {port: 8080, path: /}
        periodSeconds: 1
YAML
    done
    k -n "$namespace" wait --for=condition=Ready pod/selected pod/control --timeout=90s ||
        check_fail 'NetworkPolicy HTTP targets are not ready'
    local control_ip selected_ip result
    control_ip=$(k -n "$namespace" get pod/control -o jsonpath='{.status.podIP}') ||
        check_fail 'could not find the control target address'
    selected_ip=$(k -n "$namespace" get pod/selected -o jsonpath='{.status.podIP}') ||
        check_fail 'could not find the chart-selected target address'
    result=$(k -n obsr-deps exec "$probe" -c curl -- curl --disable --noproxy '*' --silent \
        --show-error --fail --connect-timeout 2 --max-time 3 "http://$control_ip:8080/") ||
        check_fail 'unselected NetworkPolicy control target is unreachable'
    [[ $result == ready ]] || check_fail 'unselected NetworkPolicy control did not serve the expected response'
    check_blocked obsr-deps "$probe" "http://$selected_ip:8080/" 8
    printf '  ok chart default-deny blocks the selected Pod; unselected control is reachable\n'

    k -n "$namespace" wait \
        --for='jsonpath={.status.parents[?(@.parentRef.name=="obsr")].conditions[?(@.type=="Accepted")].status}=True' \
        httproute/obsr-check-api --timeout=30s ||
        check_fail 'NetworkPolicy smoke HTTPRoute was not accepted'
    result=$(curl --disable --noproxy '*' --silent --show-error --fail \
        --retry 5 --retry-delay 1 --retry-max-time 20 \
        --connect-timeout 2 --max-time 4 --cacert "$state/ca.crt" \
        --resolve "$policy_host:8443:127.0.0.1" "https://$policy_host:8443/") ||
        check_fail 'Traefik cannot reach the chart-selected Pod'
    [[ $result == ready ]] || check_fail 'Traefik did not serve the selected Pod response'
    printf '  ok chart allows Traefik to reach the selected Pod over Gateway\n'
)
