#!/usr/bin/env bash
# Sourced by disposable kind runners. The caller provides the realm state,
# private scratch directory, domain and generated web client credentials.
login() {
    local user=$1 password=$2 state=$3 domain=$4 work=$5
    local verifier challenge request_state action redirect query code
    local id="https://id.$domain:8443" callback="https://build.$domain:8443/ui-api/v1/auth/callback"
    local oidc="$id/realms/obsr/protocol/openid-connect"
    local -a http=(curl --disable --fail --silent --show-error --noproxy '*' --max-time 20
        --cacert "$state/ca.crt" --resolve "id.$domain:8443:127.0.0.1")
    verifier=$(openssl rand -hex 32)
    request_state=$(openssl rand -hex 32)
    challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '/+' '_-' | tr -d '=')
    "${http[@]}" -c "$work/cookies" --get "$oidc/auth" --data client_id=obsr-webui \
        --data response_type=code --data-urlencode 'scope=openid profile email' --data "state=$request_state" \
        --data-urlencode "redirect_uri=$callback" --data code_challenge_method=S256 \
        --data-urlencode "code_challenge=$challenge" -o "$work/page"
    action=$(sed -n '/id="kc-form-login"/s/.* action="\([^"]*\)".*/\1/p' "$work/page" | sed 's/\&amp;/\&/g')
    [[ $action == "$id/realms/obsr/login-actions/authenticate?"* ]] || { echo 'Unexpected IdP login form' >&2; return 1; }
    redirect=$(printf '%s' "$password" | "${http[@]}" -b "$work/cookies" --data-urlencode "username=$user" \
        --data-urlencode password@- -o /dev/null -w '%{redirect_url}' "$action")
    query="&${redirect#*\?}&"
    [[ $redirect == "$callback?"* && $query == *"&state=$request_state&"* &&
        $query =~ \&code=([a-zA-Z0-9._~-]+)\& ]] || { echo "Login failed for $user" >&2; return 1; }
    code=${BASH_REMATCH[1]}
    printf 'client_secret=%s&code_verifier=%s&code=%s' "$OBSR_WEBUI_SECRET" "$verifier" "$code" |
        "${http[@]}" "$oidc/token" --data grant_type=authorization_code --data client_id=obsr-webui \
            --data-urlencode "redirect_uri=$callback" --data-binary @- | jq -er '.access_token | select(length > 0)'
}
