#!/usr/bin/env bash
set -euo pipefail

engine=$1 image=$2
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
# The throwaway loopback certificate is trusted only by the positive fixture.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$fixture/key.pem" -out "$fixture/cert.pem" 2>/dev/null
chmod 755 "$fixture"
chmod 644 "$fixture/key.pem" "$fixture/cert.pem"

tmpfs=rw,nodev,nosuid,noexec,uid=10001,gid=10001,mode=0700
"$engine" run --rm -i --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network=none --tmpfs "/input:$tmpfs" --tmpfs "/output:$tmpfs" --tmpfs "/tmp:$tmpfs" \
  --volume "$fixture:/fixture:ro" --workdir /input \
  --volume "$fixture/cert.pem:/trust/ca.crt:ro" \
  --env HOME=/nonexistent --env TMPDIR=/tmp --env CURL_CA_BUNDLE=/fixture/cert.pem \
  --env NO_PROXY=127.0.0.1 --env no_proxy=127.0.0.1 \
  --entrypoint /bin/bash "$image" -euo pipefail -s <<'SMOKE'
services=/usr/lib/obs/service

service_program() {
  /usr/bin/obsr-source-service "$@"
}

reject() {
  if "$@"; then
    printf 'Expected %s to reject the fixture\n' "$1" >&2
    exit 1
  fi
}

mkdir -p /tmp/archive/nested /output/{download,verify,recompress,extract,version,rejected}
printf 'Version: 2.5\n' > /tmp/archive/nested/payload.txt
tar -C /tmp/archive -cf /tmp/source.tar nested/payload.txt
read -r checksum _ < <(sha256sum /tmp/source.tar)

# Serve real HTTPS bytes on loopback; network=none prevents all external access.
coproc FIXTURE {
  exec /usr/bin/python3.13 -u - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        redirects = {
            "/redirect.tar": "/source.tar",
            "/userinfo.tar": f"https://user@127.0.0.1:{self.server.server_port}/source.tar",
            "/downgrade.tar": f"http://127.0.0.1:{self.server.server_port}/source.tar",
            "/loop.tar": "/loop.tar",
        }
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/source.tar":
            payload = Path("/tmp/source.tar").read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_error(404)


with HTTPServer(("127.0.0.1", 0), Fixture) as server:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/fixture/cert.pem", "/fixture/key.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    print(server.server_port)
    server.serve_forever()
PY
}
fixture_pid=$FIXTURE_PID
trap 'kill "$fixture_pid"' EXIT
read -r -t 10 port <&"${FIXTURE[0]}"

spec() {
  printf 'Name: fixture\nVersion: 1.0\nRelease: 9\nSource0: %s\n' "$1" > chain.spec
}

# Run the same prefixed-file chain as OBS: download → verify → recompress →
# extract, then use the extracted file to choose the new .spec version.
host=127.0.0.1:$port
spec "https://$host/redirect.tar"
log=$(service_program download_files --outdir /output/download 2>&1)
[[ -z $log ]]
cmp /output/download/redirect.tar /tmp/source.tar
cp /output/download/redirect.tar _service:download_files:redirect.tar
service_program verify_file --file _service:download_files:redirect.tar --verifier sha256 \
  --checksum "$checksum" --outdir /output/verify
[[ -z $(find /output/verify -mindepth 1 -print -quit) ]]
service_program recompress --file _service:download_files:redirect.tar --compression gz \
  --keep enable --outdir /output/recompress
cmp _service:download_files:redirect.tar /tmp/source.tar
gzip -dc /output/recompress/download_files:redirect.tar.gz | cmp - /tmp/source.tar
cp /output/recompress/download_files:redirect.tar.gz _service:recompress:download_files:redirect.tar.gz
service_program extract_file --archive _service:recompress:download_files:redirect.tar.gz \
  --files nested/payload.txt --outdir /output/extract
cmp /output/extract/payload.txt /tmp/archive/nested/payload.txt
cp /output/extract/payload.txt _service:extract_file:payload.txt
service_program set_version --file chain.spec --fromfile _service:extract_file:payload.txt \
  --outdir /output/version
cmp /output/version/chain.spec <(
  printf 'Name: fixture\nVersion: 2.5\nRelease: 0\nSource0: https://%s/redirect.tar\n' "$host"
)
grep -qx 'Version: 1.0' chain.spec
grep -qx 'Release: 9' chain.spec

for url in "https://$host/missing.tar" "https://user@$host/source.tar" "https://$host/userinfo.tar"; do
  spec "$url"
  reject "$services/download_files" --outdir /output/rejected
done
curl_fails_with() {
  local expected=$1 url=$2 status=0
  /usr/bin/curl --silent --location --output /dev/null "$url" || status=$?
  if (( status != expected )); then
    printf 'Expected curl exit %s for %s, got %s\n' "$expected" "$url" "$status" >&2
    exit 1
  fi
}
# An HTTP request hitting the TLS listener would also fail, but not for the
# same reason: require curl's protocol rejection before any HTTP transfer.
curl_fails_with 1 "http://$host/source.tar"
curl_fails_with 1 "https://$host/downgrade.tar"
curl_fails_with 47 "https://$host/loop.tar"
spec "https://$host/source.tar"
reject env -u CURL_CA_BUNDLE "$services/download_files" --outdir /output/rejected
reject "$services/verify_file" --file _service:download_files:redirect.tar --verifier sha256 \
  --checksum "${checksum//?/0}" --outdir /output/rejected
reject "$services/recompress" --file _service:download_files:redirect.tar --compression unknown \
  --keep enable --outdir /output/rejected
reject "$services/extract_file" --archive _service:recompress:download_files:redirect.tar.gz \
  --file nested/missing.txt --outdir /output/rejected
reject "$services/set_version" --file absent.spec --version 2.5 --outdir /output/rejected
reject service_program unknown --outdir /output/rejected
[[ -z $(find /output/rejected -mindepth 1 -print -quit) ]]
SMOKE
