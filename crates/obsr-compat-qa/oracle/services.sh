#!/usr/bin/env bash
# Install only into the disposable backend, not the host.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
tools=https://download.opensuse.org/repositories/openSUSE:/Tools/16.0
bci=https://public-dl.suse.com/SUSE/Products/SLE-BCI/16.0/x86_64/product
mkdir -p "$oracle_dir/rpms"
(
    cd "$oracle_dir/rpms" || exit 1
    while read -r checksum file; do
        case $file in
            openSUSE-Tools.asc) url=$tools/repodata/repomd.xml.key ;;
            python*) url=$bci/noarch/$file ;;
            *) url=$tools/noarch/$file ;;
        esac
        if [[ ! -f $file ]]; then
            curl -fsSL --proto '=https' --proto-redir '=https' "$url" -o "$file"
        fi
        printf '%s  %s\n' "$checksum" "$file" | sha256sum --check -
        "${compose[@]}" cp "$file" "backend:/tmp/$file"
    done <<'PACKAGES'
aa2e2c1c253bb8e3c8592af9a9c73dcdb60de1aa3122efe8d29437118d4c7a03  obs-service-recompress-0.5.2-bp160.58.1.noarch.rpm
76a117757d1c1a834a34ac2ec2d468c7733fce149ac37254ed9ef376f2301842  obs-service-set_version-0.6.6-bp160.157.1.noarch.rpm
c59b52df0441684733c446d7aeb44d51181bc4ee8a508ff374f21e766d44ab49  obs-service-verify_file-0.1.1-bp160.38.7.noarch.rpm
7f56ce4fbcb15fce4a50daf08f607f5c841dab034c1ddf721e31bf47ede9d8a6  python313-packaging-24.2-160000.2.2.noarch.rpm
cd995054b1ae0e9662b61ad41b7bb926d48e72a5acf38812160351f5606b5c23  openSUSE-Tools.asc
PACKAGES
)
"${compose[@]}" exec -T backend sh -ec '
    cd /tmp
    rpmkeys --import openSUSE-Tools.asc
    rpmkeys --checksig obs-service-*.rpm python313-packaging-*.rpm
    rpm -Uvh obs-service-*.rpm python313-packaging-*.rpm
'
"${compose[@]}" exec -d backend python3 -m http.server 8765 --directory /service-input
