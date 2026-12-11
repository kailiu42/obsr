#!/usr/bin/env bash
set -euo pipefail

tools_dir="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/obsr/helm-check-tools}"
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  printf 'The pinned Helm check tools require Linux amd64.\n' >&2
  exit 1
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf -- "$tmp_dir"' EXIT

fetch() {
  local url=$1 checksum=$2
  local output="$tmp_dir/${url##*/}"
  curl --fail --silent --show-error --location --output "$output" "$url"
  printf '%s  %s\n' "$checksum" "$output" | sha256sum --check -
}

fetch https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz \
  6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
fetch https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz \
  9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
fetch https://github.com/helm-unittest/helm-unittest/releases/download/v1.3.0/helm-unittest-linux-amd64-1.3.0.tgz \
  086174ce86e866266a70d1144764a8eac7dc04b9825141df09df0900773b040a
fetch https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml \
  4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1
fetch https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz \
  8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198

tar -xzf "$tmp_dir/helm-v4.3.3-linux-amd64.tar.gz" -C "$tmp_dir" linux-amd64/helm
tar -xzf "$tmp_dir/kubeconform-linux-amd64.tar.gz" -C "$tmp_dir" kubeconform
tar -xJf "$tmp_dir/shellcheck-v0.11.0.linux.x86_64.tar.xz" -C "$tmp_dir" shellcheck-v0.11.0/shellcheck
# This platform archive already contains the plugin binary; no install hook is needed.
tar -xzf "$tmp_dir/helm-unittest-linux-amd64-1.3.0.tgz" -C "$tmp_dir" \
  plugin.yaml untt-linux-amd64

install -Dm755 "$tmp_dir/linux-amd64/helm" "$tools_dir/bin/helm"
install -Dm755 "$tmp_dir/kubeconform" "$tools_dir/bin/kubeconform"
install -Dm755 "$tmp_dir/shellcheck-v0.11.0/shellcheck" "$tools_dir/bin/shellcheck"
install -Dm755 "$tmp_dir/untt-linux-amd64" "$tools_dir/plugins/helm-unittest/untt-linux-amd64"
install -Dm644 "$tmp_dir/plugin.yaml" "$tools_dir/plugins/helm-unittest/plugin.yaml"
install -Dm644 "$tmp_dir/standard-install.yaml" "$tools_dir/standard-install.yaml"
