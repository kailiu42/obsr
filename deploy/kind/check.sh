#!/usr/bin/env bash
# Sourced by obsr-kind.sh; keep smoke resources and traps scoped to this subshell.
check_environment() (
    set +x
    set -euo pipefail
    : "${domain:?}" "${issuer:?}" "${state:?}" "${here:?}" "${app_release:?}" "${context:?}"
    : "${POSTGRES_IMAGE:?}" "${VALKEY_IMAGE:?}" "${CHECK_CURL_IMAGE:?}" "${CHECK_FS_IMAGE:?}"
    : "${OBSR_WORKER_SECRET:?}" "${OBSR_CI_SECRET:?}"
    : "${OBSR_WEBUI_SECRET:?}" "${OBSR_ADMIN_PASSWORD:?}" "${OBSR_ALICE_PASSWORD:?}" "${OBSR_BOB_PASSWORD:?}"

    local mode=${1:-full} namespace='' probe='' claim='' signer_probe='' forward_pid=''
    local mcp_origin="https://mcp.$domain:8443" mcp_metadata='/.well-known/oauth-protected-resource'
    local mcp_version=2026-07-28 mcp_tool=obsr_instance_read mcp_api_host="$app_release-api-mcp.obsr.svc"
    local issuer_host=${issuer#https://}
    issuer_host=${issuer_host%%:*}
    local gateway_host=rke2-traefik.kube-system.svc.cluster.local
    local gateway_ip discovery="$issuer/.well-known/openid-configuration"
    local oidc="$issuer/protocol/openid-connect"
    local ui="https://build.$domain:8443/ui-api/v1" source_url="https://api.$domain:8443/source"
    local callback="$ui/auth/callback" tmp='' deployed mcp_webui_tokens='' mcp_ro_tokens='' mcp_deployed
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
        if [[ -n $forward_pid ]]; then
            stop_mcp_forward
        fi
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
            --connect-to "build.$domain:8443:127.0.0.1:8443" \
            --connect-to "mcp.$domain:8443:127.0.0.1:8443" "$@"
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

    pkce_tokens() {
        local user=$1 password=$2 client=$3 redirect=$4 scopes=$5 nonce=$6 secret=${7:-}
        local jar="$tmp/oidc-$user-$client" location page verifier challenge request_state code
        verifier=$(openssl rand -hex 32)
        challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary |
            openssl base64 -A | tr '/+' '_-' | tr -d '=')
        request_state=$(openssl rand -hex 32)
        page=$(login_curl "$oidc/auth" --get --data "client_id=$client" --data response_type=code \
            --data-urlencode "scope=$scopes" --data-urlencode "redirect_uri=$redirect" \
            --data code_challenge_method=S256 --data "state=$request_state" \
            --data "nonce=$nonce" --data "code_challenge=$challenge") ||
            check_fail "authorization failed for $user ($client)"
        login_form "$page" "$redirect?"
        local query="&${location#*\?}&"
        [[ $query == *"&state=$request_state&"* && $query == *"&iss=$encoded_issuer&"* &&
            $secret != *[![:xdigit:]]* && $query =~ \&code=([a-zA-Z0-9._~-]+)\& ]] ||
            check_fail "invalid authorization response or client configuration for $user ($client)"
        code=${BASH_REMATCH[1]}
        {
            printf 'data = "code=%s&code_verifier=%s"\n' "$code" "$verifier"
            if [[ -n $secret ]]; then
                printf 'data = "client_secret=%s"\n' "$secret"
            fi
        } | check_host_curl --config - --data grant_type=authorization_code --data "client_id=$client" \
            --data-urlencode "redirect_uri=$redirect" "$oidc/token" 2>/dev/null ||
            check_fail "code exchange failed for $user ($client)"
    }

    check_user() {
        local user=$1 password=$2 nonce tokens
        nonce=$(openssl rand -hex 32)
        tokens=$(pkce_tokens "$user" "$password" obsr-webui "$callback" 'openid profile email' "$nonce" "$OBSR_WEBUI_SECRET") ||
            check_fail "Web UI token request failed for $user"
        check_tokens "$user" "$tokens" obsr-webui "$nonce" || check_fail "unexpected token claims for $user"
        printf '  ok S256 login and token claims for %s\n' "$user"
        check_source "$user" "$tokens"
        if [[ $user == alice ]]; then
            mcp_webui_tokens=$tokens
        fi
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

    mcp_token() {
        local client=$1 resource=$2 secret=${3:-} tokens nonce
        if [[ -n $secret ]]; then
            tokens=$(printf '%s' "$secret" |
                check_host_curl --data grant_type=client_credentials --data "client_id=$client" \
                    --data-urlencode 'client_secret@-' "$oidc/token") || check_fail "token request failed for $client"
        else
            nonce=$(openssl rand -hex 32)
            tokens=$(pkce_tokens alice "$OBSR_ALICE_PASSWORD" "$client" http://127.0.0.1:8765/callback openid "$nonce") ||
                check_fail "token request failed for $client"
        fi
        jq -e --arg issuer "$issuer" --arg client "$client" --arg resource "$resource" '
            .access_token | split(".") | select(length == 3) | .[1]
            | gsub("-"; "+") | gsub("_"; "/")
            | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d | fromjson
            | .iss == $issuer and .azp == $client and (.sub | strings | length > 0)
              and ([.aud] | flatten) == [$resource]
        ' <<<"$tokens" >/dev/null 2>&1 || check_fail "$client did not get exactly audience $resource"
        printf '%s\n' "$tokens"
    }

    mcp_bearer_config() {
        jq -er '.access_token | select(test("^[A-Za-z0-9._-]+$"))
            | "header = \"Authorization: Bearer \(.)\""' <<<"$1"
    }

    mcp_expect_status() {
        local expected=$1 path=$2 method=$3 expected_body=${4:-} status output=/dev/null
        if [[ -n $expected_body ]]; then output=$tmp/mcp-status-body; fi
        status=$(check_host_curl --no-fail -X "$method" -o "$output" -w '%{http_code}' "$mcp_origin$path") ||
            check_fail "$method $path could not be reached"
        [[ $status == "$expected" ]] || check_fail "$method $path returned $status, expected $expected"
        if [[ -n $expected_body ]]; then
            cmp -s "$output" <(printf '%s\n' "$expected_body") ||
                check_fail "$method $path did not return the Traefik default response"
        fi
    }

    mcp_discovery() {
        local resource=$mcp_origin$1 metadata=$mcp_origin$mcp_metadata$1 status
        check_host_curl "$metadata" | jq -e --arg resource "$resource" --arg issuer "$issuer" '
            . == {resource: $resource, authorization_servers: [$issuer], bearer_methods_supported: ["header"]}
        ' >/dev/null || check_fail "unexpected protected-resource metadata for $resource"
        status=$(check_host_curl --no-fail -X POST -D "$tmp/mcp-headers" -o /dev/null -w '%{http_code}' "$resource") ||
            check_fail "anonymous POST failed for $resource"
        [[ $status == 401 ]] || check_fail "expected anonymous 401 for $resource, got $status"
        tr -d '\r' <"$tmp/mcp-headers" |
            grep -Fxi "www-authenticate: Bearer realm=\"obsr\", resource_metadata=\"$metadata\"" >/dev/null ||
            check_fail "missing anonymous 401 or Bearer challenge for $resource"
    }

    mcp_rpc() {
        local path=$1 tokens=$2 method=$3 expected=$4 params='{}' status config
        local -a call_headers=()
        if [[ $method == tools/call ]]; then
            call_headers=(-H "Mcp-Name: $mcp_tool")
            params=$(jq -cn --arg name "$mcp_tool" '{name: $name, arguments: {action: "about"}}')
        fi
        config=$(mcp_bearer_config "$tokens") || check_fail 'MCP access token missing or malformed'
        status=$(
            jq -cnr --arg method "$method" --arg version "$mcp_version" --argjson params "$params" '
                {jsonrpc: "2.0", id: 1, method: $method, params: ($params + {_meta: {
                    "io.modelcontextprotocol/protocolVersion": $version,
                    "io.modelcontextprotocol/clientInfo": {name: "obsr-kind-check", version: "1"},
                    "io.modelcontextprotocol/clientCapabilities": {}
                }})}
                | "data = \(tojson | @json)"
            ' |
                { printf '%s\n' "$config"; cat; } |
                check_host_curl --config - --no-fail -D "$tmp/mcp-headers" -o "$tmp/mcp-body" -w '%{http_code}' \
                    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
                    -H "Origin: $mcp_origin" -H "Mcp-Protocol-Version: $mcp_version" -H "Mcp-Method: $method" \
                    "${call_headers[@]}" "$mcp_origin$path"
        ) || check_fail "$method request failed on $path"
        [[ $status == "$expected" ]] || check_fail "$method on $path returned $status, expected $expected"
        if [[ $expected == 200 ]]; then
            jq -e --arg method "$method" --arg version "$mcp_version" --arg tool "$mcp_tool" '
                .jsonrpc == "2.0" and .id == 1 and .error == null
                and (.result | if $method == "server/discover" then
                       .supportedVersions == [$version] and .capabilities == {tools: {}}
                     elif $method == "tools/list" then
                       any(.tools[]; .name == $tool and (.inputSchema.properties.action.enum |
                           index("about") != null and index("current_principal") != null))
                     else
                       .isError != true and (.structuredContent.data
                         | all(.title, .description, .revision; type == "string" and length > 0))
                     end)
            ' "$tmp/mcp-body" >/dev/null || check_fail "unexpected $method result on $path"
        fi
    }

    check_mcp_endpoints() {
        local endpoints=$1 path method rw='' tokens status
        mcp_discovery /readonly
        mcp_ro_tokens=$(mcp_token obsr-mcp-agent-readonly "$mcp_origin/readonly") || exit 1
        for method in server/discover tools/list tools/call; do
            mcp_rpc /readonly "$mcp_ro_tokens" "$method" 200
        done
        if [[ $endpoints == readonly ]]; then
            mcp_expect_status 404 / POST
            mcp_expect_status 404 "$mcp_metadata" GET
        else
            mcp_discovery ''
            rw=$(mcp_token obsr-mcp-agent "$mcp_origin") || exit 1
            for method in server/discover tools/list tools/call; do
                mcp_rpc / "$rw" "$method" 200
            done
        fi
        if [[ $mode == full ]]; then
            for path in /internal/mcp/v1/ro/instance/about /x "$mcp_metadata/readonly/extra" "$mcp_metadata/extra"; do
                mcp_expect_status 404 "$path" GET
            done
            mcp_rpc /readonly "$mcp_webui_tokens" server/discover 401
            if [[ $endpoints == both ]]; then
                mcp_rpc / "$mcp_webui_tokens" server/discover 401
                mcp_rpc / "$mcp_ro_tokens" server/discover 401
                mcp_rpc /readonly "$rw" server/discover 401
            fi
            for tokens in "$mcp_ro_tokens" "$rw"; do
                [[ -n $tokens ]] || continue
                status=$(mcp_bearer_config "$tokens" | check_host_curl --config - --no-fail -o /dev/null -w '%{http_code}' "$source_url") ||
                    check_fail 'MCP token public /source request failed'
                [[ $status == 401 ]] || check_fail "public /source did not reject MCP audience with 401 (HTTP $status)"
            done
        fi
    }

    ready_pods() {
        k -n obsr get pods -l "app.kubernetes.io/instance=$app_release,app.kubernetes.io/component=$1" -o json |
            jq -er '[.items[] | select(.metadata.deletionTimestamp == null)
              | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
              | .metadata.name] | select(length > 0) | .[]'
    }

    check_mcp_replicas() {
        local tokens=$1 pod trace pending pods attempt
        pods=$(ready_pods mcp) || check_fail 'no ready MCP Pods'
        local -A missing=()
        while IFS= read -r pod; do missing[$pod]=1; done <<<"$pods"
        # Correlate our own audited calls, not traffic from someone else's check.
        : >"$tmp/mcp-traces"
        for attempt in {1..40}; do
            mcp_rpc /readonly "$tokens" tools/call 200
            trace=$(sed -nE 's/^[Xx]-[Rr]equest-[Ii][Dd]: ([0-9a-f-]{36})\r?$/\1/p' "$tmp/mcp-headers")
            [[ -n $trace ]] || check_fail 'MCP response is missing an audit trace ID'
            printf '%s\n' "$trace" >>"$tmp/mcp-traces"
            pending=0
            for pod in "${!missing[@]}"; do
                if k -n obsr logs "$pod" -c mcp --since=5m |
                    jq -eRn --rawfile traces "$tmp/mcp-traces" '
                        ($traces | split("\n") - [""]) as $wanted
                        | reduce (inputs | fromjson? | select(.target == "obsr_mcp::audit") | .fields) as $event
                            (false; . or ($event | .message == "MCP request" and .authorization == "allowed"
                              and .action == "about" and .http_status == 200
                              and (.trace_id as $id | $wanted | index($id) != null)))
                    ' >/dev/null; then
                    unset 'missing[$pod]'
                else
                    pending=$((pending + 1))
                fi
            done
            if [[ $pending == 0 ]]; then
                printf '  ok authenticated MCP calls audited by every ready MCP replica\n'
                return
            fi
        done
        check_fail "MCP calls missed replicas after $attempt requests: ${!missing[*]}"
    }

    stop_mcp_forward() {
        kill "$forward_pid" 2>/dev/null || :
        wait "$forward_pid" 2>/dev/null || :
        forward_pid=''
    }

    check_mcp_listener() {
        local expected=$1 pods pod attempt port status code
        local -a internal_curl
        pods=$(ready_pods api) || check_fail 'no ready API Pods'
        while IFS= read -r pod; do
            # Port-forward bypasses NetworkPolicy so its deny cannot mask the
            # absence of TLS client verification (or an open port on rollback).
            kubectl --context "$context" -n obsr port-forward --address 127.0.0.1 "pod/$pod" :8443 \
                >"$tmp/mcp-forward" 2>&1 &
            forward_pid=$!
            for attempt in {1..50}; do
                port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) -> 8443$/\1/p' "$tmp/mcp-forward")
                [[ -z $port ]] || break
                sleep .1
            done
            [[ -n $port ]] || check_fail "could not forward API $pod:8443"
            internal_curl=(check_host_curl --connect-to "$mcp_api_host:8443:127.0.0.1:$port"
                --cacert "$state/mcp-tls/ca.crt" --no-fail -o /dev/null -w '%{http_code}'
                "https://$mcp_api_host:8443/internal/mcp/v1/ro/instance/about")
            if [[ $expected == closed ]]; then
                if "${internal_curl[@]}" >"$tmp/mcp-http-code" 2>"$tmp/mcp-tls-error"; then
                    check_fail "API $pod:8443 still responds after disabling MCP"
                fi
                grep -q 'connect: connection refused' "$tmp/mcp-forward" ||
                    check_fail "could not prove API $pod:8443 is closed"
            else
                status=$("${internal_curl[@]}" --cert "$state/mcp-tls/client.crt" --key "$state/mcp-tls/client.key") ||
                    check_fail "API $pod:8443 did not accept the MCP client certificate"
                [[ $status == 401 ]] || check_fail "API $pod:8443 expected 401 without a bearer token, got $status"
                code=0
                status=$("${internal_curl[@]}" 2>"$tmp/mcp-tls-error") || code=$?
                [[ $status == 000 && ( $code == 35 || $code == 55 || $code == 56 ) ]] ||
                    check_fail "API $pod:8443 did not reject a missing client certificate at TLS (curl $code, HTTP $status)"
            fi
            stop_mcp_forward
        done <<<"$pods"
        printf '  ok API private listener %s on every ready API replica\n' "$expected"
    }

    check_mcp() {
        local endpoints
        stage 'Check MCP exact routes, audiences and private mTLS'
        k -n obsr rollout status "$mcp_deployed" --timeout=180s || check_fail 'MCP is not ready'
        endpoints=$(h -n obsr get values "$app_release" --all -o json | jq -er '.mcp.endpoints') ||
            check_fail 'cannot read MCP endpoint mode'
        check_mcp_endpoints "$endpoints"
        : "${OBSR_MCP_CI_SECRET:?run up to provision MCP credentials}"
        : "${OBSR_MCP_CI_READONLY_SECRET:?run up to provision MCP credentials}"
        mcp_token obsr-mcp-ci "$mcp_origin" "$OBSR_MCP_CI_SECRET" >/dev/null || exit 1
        mcp_token obsr-mcp-ci-readonly "$mcp_origin/readonly" "$OBSR_MCP_CI_READONLY_SECRET" >/dev/null || exit 1
        check_mcp_replicas "$mcp_ro_tokens"
        check_blocked obsr-deps "$probe" "https://$mcp_api_host:8443/" 8
        check_mcp_listener 'requires a client certificate'
        printf '  ok MCP discovery, audience isolation and tool responses\n'
    }

    check_mcp_rollout_phase() {
        local phase=$1 remaining path
        if [[ $phase == disabled ]]; then
            remaining=$(k -n obsr get "deployment/$app_release-mcp" "service/$app_release-mcp" \
                "service/$app_release-api-mcp" "httproute/$app_release-mcp" "serviceaccount/$app_release-mcp" \
                --ignore-not-found -o name) || check_fail 'cannot inspect disabled MCP resources'
            [[ -z $remaining ]] || check_fail "MCP was disabled but retained resources: $remaining"
            for path in / /readonly; do mcp_expect_status 404 "$path" POST; done
            for path in "$mcp_metadata" "$mcp_metadata/readonly"; do mcp_expect_status 404 "$path" GET; done
            check_mcp_listener closed
        else
            k -n obsr rollout status "deployment/$app_release-mcp" --timeout=180s || check_fail 'MCP is not ready'
            check_mcp_endpoints "$phase"
        fi
    }

    check_mcp_policy() {
        local host=$1 selected_ip=$2 control_ip=$3 status
        # Use only the disposable chart release and its synthetic backends.
        # If the gateway were permitted to reach port 8443 it would get 200.
        check_blocked "$namespace" pod/control "http://$selected_ip:8443/mtls-probe" 8
        status=$(k -n "$namespace" exec pod/selected -c curl -- curl --disable --noproxy '*' --silent \
            --show-error --fail --max-time 3 "http://$control_ip:8443/mtls-probe") ||
            check_fail 'unselected MCP policy control is unreachable'
        [[ $status == ready ]] || check_fail 'MCP policy control did not respond'
        status=$(k -n "$namespace" exec pod/selected -c curl -- curl --disable --noproxy '*' --silent \
            --show-error --fail --max-time 3 'http://127.0.0.1:8443/mtls-probe') ||
            check_fail 'selected MCP policy target is not listening on 8443'
        [[ $status == ready ]] || check_fail 'MCP policy target did not respond'
        k -n "$namespace" create -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: mcp-deny-probe
spec:
  parentRefs:
    - {name: obsr, namespace: kube-system, sectionName: obsr-web}
  hostnames: [$host]
  rules:
    - matches:
        - path: {type: Exact, value: /mtls-probe}
      timeouts: {request: 5s}
      backendRefs:
        - {name: obsr-check-api-mcp, port: 8443}
YAML
        wait_mcp_probe_route mcp-deny-probe
        status=$(check_host_curl --no-fail --connect-to "$host:8443:127.0.0.1:8443" \
            -o /dev/null -w '%{http_code}' "https://$host:8443/mtls-probe") ||
            check_fail 'Gateway cannot serve the MCP policy test route'
        [[ $status == 504 ]] || check_fail "Gateway-to-API port 8443 should time out (HTTP $status)"
        printf '  ok Gateway and unselected Pod blocked from the chart-selected MCP listener port\n'
    }

    wait_mcp_probe_route() {
        local condition
        for condition in Accepted ResolvedRefs; do
            k -n "$namespace" wait --timeout=30s \
                --for="jsonpath={.status.parents[?(@.parentRef.name==\"obsr\")].conditions[?(@.type==\"$condition\")].status}=True" \
                "httproute/$1" >/dev/null || check_fail "probe HTTPRoute $1 condition $condition not True"
        done
    }

    check_mcp_sse() {
        local host="mcp-sse-probe.$domain" path=/cgi-bin/events
        k -n "$namespace" create configmap mcp-sse-probe --from-file=events=/dev/stdin >/dev/null <<'SH'
#!/bin/sh
printf 'Content-Type: text/event-stream\r\nCache-Control: no-store\r\n\r\n'
for n in 1 2 3; do
    printf 'data: %s\n\n' "$n"
    [ "$n" = 3 ] || sleep 1
done
SH
        k -n "$namespace" create -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: mcp-sse-probe
  labels: {obsr.dev/check: mcp-sse}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
    - name: http
      image: $CHECK_FS_IMAGE
      command: [httpd, -f, -p, "8080", -h, /probe]
      readinessProbe:
        tcpSocket: {port: 8080}
        periodSeconds: 1
      volumeMounts:
        - {name: cgi, mountPath: /probe/cgi-bin, readOnly: true}
  volumes:
    - name: cgi
      configMap:
        name: mcp-sse-probe
        defaultMode: 365
---
apiVersion: v1
kind: Service
metadata:
  name: mcp-sse-probe
spec:
  selector: {obsr.dev/check: mcp-sse}
  ports: [{name: http, port: 8080, targetPort: 8080}]
YAML
        k -n "$namespace" wait --for=condition=Ready pod/mcp-sse-probe --timeout=90s ||
            check_fail 'SSE probe is not ready'
        # Copy the live MCP route's Exact path matcher, timeouts and parent.
        k -n obsr get "httproute/$app_release-mcp" -o json |
            jq -e --arg host "$host" --arg path "$path" --arg ns "$namespace" '
                [.spec.rules[] | select(any(.matches[]?; .path == {type: "Exact", value: "/readonly"}))]
                as $rules
                | select(($rules | length) == 1 and $rules[0].timeouts.request != null)
                | {apiVersion, kind, metadata: {name: "mcp-sse-probe", namespace: $ns},
                   spec: {parentRefs: .spec.parentRefs, hostnames: [$host],
                     rules: [($rules[0] | .matches = [{path: {type: "Exact", value: $path}}]
                       | .backendRefs = [{name: "mcp-sse-probe", port: 8080}])]}}
            ' | k -n "$namespace" create -f - >/dev/null ||
            check_fail 'cannot create the SSE probe route from the live MCP route'
        wait_mcp_probe_route mcp-sse-probe
        check_host_curl --no-buffer --connect-to "$host:8443:127.0.0.1:8443" \
            -H 'Accept: text/event-stream' -D "$tmp/sse-headers" "https://$host:8443$path" |
            (
                first='' count=0
                while IFS= read -r line; do
                    [[ -n $line ]] || continue
                    count=$((count + 1))
                    [[ $line == "data: $count" ]] || exit 1
                    if [[ $count == 1 ]]; then first=$SECONDS; fi
                done
                [[ $count == 3 && $((SECONDS - first)) -ge 1 ]]
            ) || check_fail 'SSE probe did not deliver its first event before the end of the stream'
        grep -Eiq '^content-type:[[:space:]]*text/event-stream' "$tmp/sse-headers" ||
            check_fail 'SSE probe did not return text/event-stream'
        printf '  ok Traefik streams SSE events before the response ends\n'
    }

    for tool in curl jq openssl; do
        command -v "$tool" >/dev/null || check_fail "$tool is required"
    done
    [[ -r $state/ca.crt ]] || check_fail 'development CA is missing; run up first'
    local encoded_issuer
    encoded_issuer=$(jq -nr --arg issuer "$issuer" '$issuer | @uri')
    trap check_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    tmp=$(mktemp -d "$state/check.XXXXXX")
    if [[ $mode == ingress ]]; then
        local path method since pods pod
        local -a unmapped=(/unmapped /x /readonly/ /readonly/extra /internal/mcp/v1/ro/instance/about
            "$mcp_metadata/extra" "$mcp_metadata/readonly/extra")
        k -n obsr rollout status "deployment/$app_release-mcp" --timeout=180s || check_fail 'MCP is not ready'
        # Register the user and verify the same issuer through the temporary Keycloak Ingress.
        check_session alice "$OBSR_ALICE_PASSWORD"
        check_mcp_endpoints both
        printf '  ok MCP Ingress discovery, Bearer challenges and tools on both endpoints\n'
        since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
        for path in "${unmapped[@]}"; do
            for method in GET POST; do
                mcp_expect_status 404 "$path" "$method" '404 page not found'
                printf '  ok %s %s: Traefik 404\n' "$method" "$path"
            done
        done
        pods=$(ready_pods mcp) || check_fail 'no ready MCP Pods'
        while IFS= read -r pod; do
            # Audits omit raw request paths. In this disposable environment no
            # MCP request should be audited during the negative probes.
            k -n obsr logs "$pod" -c mcp --since-time="$since" |
                jq -eRn --arg since "$since" '
                    all(inputs | fromjson? | select(.timestamp > $since);
                        .target != "obsr_mcp::audit" or .fields.message != "MCP request")
                ' \
                >/dev/null || check_fail "cannot confirm the unmatched requests stayed at the edge ($pod)"
        done <<<"$pods"
        exit
    fi
    if [[ $mode != full ]]; then
        deployed=deployment/$app_release-api
        k -n obsr rollout status "$deployed" --timeout=180s || check_fail 'API is not ready'
        k -n obsr rollout status "deployment/$app_release-webui" --timeout=180s || check_fail 'Web UI is not ready'
        check_device_login alice "$OBSR_ALICE_PASSWORD"
        check_session alice "$OBSR_ALICE_PASSWORD"
        check_mcp_rollout_phase "$mode"
        exit
    fi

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

    local rejected status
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
    mcp_deployed=$(k -n obsr get "deployment/$app_release-mcp" --ignore-not-found -o name) ||
        check_fail 'cannot determine MCP deployment status'
    if [[ -n $mcp_deployed ]]; then
        check_mcp
    fi

    local policy_host="$namespace.$domain"
    local -a policy_mcp_values=()
    local policy_http='mkdir /tmp/check; printf ready > /tmp/check/index.html; exec httpd -f -p 8080 -h /tmp/check'
    if [[ -n $mcp_deployed ]]; then
        policy_mcp_values=(-f "$here/values-mcp.yaml" --set mcp.replicas=0
            --set-string "routing.hosts.mcp=mcp-$namespace.$domain")
        policy_http='mkdir /tmp/check; printf ready > /tmp/check/index.html; printf ready > /tmp/check/mtls-probe; httpd -p 8443 -h /tmp/check; exec httpd -f -p 8080 -h /tmp/check'
    fi
    k label namespace "$namespace" obsr.dev/gateway-access=true >/dev/null
    h -n "$namespace" install obsr-check "$here/../helm/obsr" \
        --values "$here/values-dev.yaml" \
        "${policy_mcp_values[@]}" \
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
      command: [sh, -ec, '$policy_http']
      ports: [{name: http, containerPort: 8080}, {name: mcp-mtls, containerPort: 8443}]
      readinessProbe:
        httpGet: {port: 8080, path: /}
        periodSeconds: 1
    - name: curl
      image: $CHECK_CURL_IMAGE
      command: [sleep, "3600"]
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
    if [[ -n $mcp_deployed ]]; then
        check_mcp_policy "$policy_host" "$selected_ip" "$control_ip"
        check_mcp_sse
    fi
)

mcp_rollout_check() (
    set +avx
    local revision restore=false
    h -n obsr get values "$app_release" --all -o json |
        jq -e '.mcp.enabled and .mcp.endpoints == "both"' >/dev/null ||
        die 'start mcp-rollout-check from the Kind MCP overlay in both mode'
    revision=$(h -n obsr history "$app_release" -o json |
        jq -er '[.[] | select(.status == "deployed")] | select(length == 1) | .[0].revision') ||
        die 'cannot determine the original deployed Helm revision'

    # shellcheck disable=SC2317,SC2329
    restore_mcp_on_exit() {
        local status=$?
        trap - EXIT
        if [[ $restore == true ]]; then
            h -n obsr rollback "$app_release" "$revision" --wait --timeout 5m ||
                die "could not restore Helm revision $revision"
        fi
        exit "$status"
    }

    trap restore_mcp_on_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    stage 'Roll out MCP read-only'
    restore=true
    h -n obsr upgrade "$app_release" "$here/../helm/obsr" --reuse-values --wait --timeout 5m \
        --set mcp.endpoints=readonly
    check_environment readonly
    stage 'Disable MCP and verify existing clients'
    h -n obsr upgrade "$app_release" "$here/../helm/obsr" --reuse-values --wait --timeout 5m \
        --set mcp.enabled=false
    check_environment disabled
    stage "Restore Helm revision $revision and verify both endpoints"
    h -n obsr rollback "$app_release" "$revision" --wait --timeout 5m
    restore=false
    check_environment both
)

mcp_ingress_check() (
    set +avx
    local traefik=rke2-traefik tls_secret=obsr-dev-ingress-tls keycloak_ingress=obsr-keycloak-ingress-check
    local app_revision traefik_revision app_changed=false traefik_changed=false
    local app_tls=false keycloak_tls=false keycloak_route=false
    h -n obsr get values "$app_release" --all -o json |
        jq -e '.mcp.enabled and .mcp.endpoints == "both" and .routing.mode == "gateway"' >/dev/null ||
        die 'start mcp-ingress-check from the Kind Gateway release with MCP in both mode'
    h -n kube-system get values "$traefik" --all -o json |
        jq -e '.providers.kubernetesGateway.enabled and (.providers.kubernetesIngress.enabled | not)
               and .updateStrategy.rollingUpdate == {maxUnavailable: 1, maxSurge: 0}' >/dev/null ||
        die 'run up first to configure the Kind Gateway-only Traefik and its hostPort rollout strategy'
    app_revision=$(h -n obsr history "$app_release" -o json |
        jq -er '[.[] | select(.status == "deployed")] | select(length == 1) | .[0].revision') ||
        die 'cannot determine the original OBSR Helm revision'
    traefik_revision=$(h -n kube-system history "$traefik" -o json |
        jq -er '[.[] | select(.status == "deployed")] | select(length == 1) | .[0].revision') ||
        die 'cannot determine the original Traefik Helm revision'

    # shellcheck disable=SC2317,SC2329
    restore_ingress_on_exit() {
        local status=$? restored=true
        trap - EXIT
        trap '' INT TERM
        stage 'Restore the Kind Gateway configuration'
        if [[ $traefik_changed == true ]]; then
            h -n kube-system rollback "$traefik" "$traefik_revision" --wait --timeout 5m || restored=false
            k -n kube-system rollout status "daemonset/$traefik" --timeout=120s || restored=false
        fi
        if [[ $app_changed == true ]]; then
            h -n obsr rollback "$app_release" "$app_revision" --wait --timeout 5m || restored=false
        fi
        if [[ $keycloak_route == true ]]; then
            k -n obsr-deps delete "ingress/$keycloak_ingress" --ignore-not-found --timeout=30s || restored=false
        fi
        if [[ $keycloak_tls == true ]]; then
            k -n obsr-deps delete "secret/$tls_secret" --ignore-not-found --timeout=30s || restored=false
        fi
        if [[ $app_tls == true ]]; then
            k -n obsr delete "secret/$tls_secret" --ignore-not-found --timeout=30s || restored=false
        fi
        if [[ $traefik_changed == true ]]; then
            k -n kube-system wait --for=condition=Programmed gateway/obsr --timeout=120s || restored=false
            if [[ $restored == true ]] && ! check_environment both; then restored=false; fi
        fi
        if [[ $restored == false ]]; then
            printf 'Gateway restoration or verification failed. Inspect with KUBECONFIG=%q:\n' "$KUBECONFIG" >&2
            printf '  helm -n kube-system rollback %q %q --wait --timeout 5m\n' "$traefik" "$traefik_revision" >&2
            printf '  helm -n obsr rollback %q %q --wait --timeout 5m\n' "$app_release" "$app_revision" >&2
            printf '  kubectl -n obsr-deps delete ingress/%s secret/%s --ignore-not-found\n' "$keycloak_ingress" "$tls_secret" >&2
            printf '  kubectl -n obsr delete secret/%s --ignore-not-found\n' "$tls_secret" >&2
            printf '  %q check\n' "$here/obsr-kind.sh" >&2
            if [[ $status == 0 ]]; then status=1; fi
        fi
        exit "$status"
    }

    create_ingress_tls() {
        k -n kube-system get secret obsr-dev-tls -o json |
            jq --arg name "$tls_secret" --arg ns "$1" \
                '{apiVersion, kind, type, data, metadata: {name: $name, namespace: $ns}}' |
            k -n "$1" create -f -
    }

    trap restore_ingress_on_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    create_ingress_tls obsr
    app_tls=true
    create_ingress_tls obsr-deps
    keycloak_tls=true
    # Keycloak normally has only an HTTPRoute. Preserve its issuer and the
    # two public path prefixes while the Gateway provider is unavailable.
    k -n obsr-deps create ingress "$keycloak_ingress" --class=obsr \
        --rule="id.$domain/realms/obsr*=obsr-keycloak:8080,tls=$tls_secret" \
        --rule="id.$domain/resources*=obsr-keycloak:8080,tls=$tls_secret"
    keycloak_route=true

    stage 'Switch Traefik to Ingress-only'
    traefik_changed=true
    h -n kube-system upgrade "$traefik" "$state/traefik.tgz" --reuse-values --wait --timeout 5m \
        --set providers.kubernetesGateway.enabled=false --set providers.kubernetesIngress.enabled=true \
        --set ingressClass.enabled=true --set ingressClass.isDefaultClass=false --set-string ingressClass.name=obsr
    k -n kube-system rollout status "daemonset/$traefik" --timeout=120s

    stage 'Switch OBSR to Ingress and verify the four MCP Exact paths'
    app_changed=true
    h -n obsr upgrade "$app_release" "$here/../helm/obsr" --reuse-values --wait --timeout 5m \
        --set routing.mode=ingress --set routing.ingress.preset=traefik \
        --set-string routing.ingress.className=obsr --set-string "routing.ingress.tlsSecret=$tls_secret"
    k get httproutes -A -o json | jq -e --arg host "mcp.$domain" '
        all(.items[].spec.hostnames[]?; . != $host)
    ' >/dev/null || die 'an HTTPRoute still claims the MCP host'
    k get ingress -A -o json | jq -e --arg host "mcp.$domain" --arg service "$app_release-mcp" '
        [.items[].spec.rules[]? | select(.host == $host)] as $rules
        | ($rules | length) == 1
        and ($rules[0].http.paths | sort_by(.path) |
            map(select(.pathType == "Exact" and .backend.service.name == $service) | .path))
            == ["/", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/readonly", "/readonly"]
        and ($rules[0].http.paths | length) == 4
    ' >/dev/null || die 'expected four Exact Ingress paths with only the MCP Service as backend'
    check_environment ingress
)
