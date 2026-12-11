#!/bin/sh
set -eu

revision=5471c710af05139f9e39b2fad3b43e425629e69f
fixtures=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/osc" "$work/upstream" "$work/v2"
gh api "repos/kailiu42/osc/tarball/$revision" > "$work/osc.tar.gz"
tar -xzf "$work/osc.tar.gz" --strip-components=1 -C "$work/osc"

copy_fixture() {
    cp -R "$work/osc/tests/$2/.osc" "$work/upstream/$1"
}
copy_fixture commit commit_fixtures/osctest/branch
copy_fixture update update_fixtures/osctest/services
copy_fixture deletefile deletefile_fixtures/osctest/already_deleted
copy_fixture difffile difffile_fixtures/osctest/remote_simple
copy_fixture repairwc repairwc_fixtures/osctest/buildfiles
copy_fixture project project_package_status_fixtures/osctest

cd "$work/osc"
"${OSC_PYTHON:-python3}" - "$work" <<'PY'
import shutil
import sys
from pathlib import Path

from osc.obs_scm import File, Store

work = Path(sys.argv[1])
upstream = work / "upstream"
synthetic = work / "synthetic"
synthetic.mkdir()

collision = synthetic / "collision"
collision.mkdir()
store = Store(collision, check=False)
store.write_string("_osclib_version", "1.0")
store.apiurl = "http://localhost"
store.project = "project name"
store.package = "package name"
store.is_package = True
store.write_string("sources", "")
store.files = [File("sources", "aabbcc", 0, 0)]

legacy = synthetic / "legacy" / ".osc"
shutil.copytree(upstream / "update", legacy)
(legacy / "_osclib_version").write_bytes(b"0.99\n")
files = legacy / "_files"
files.write_bytes(files.read_bytes().replace(b'name="_service:exists"', b'name="_service_exists"'))
(legacy / "_service_exists").write_bytes(b"tracked underscore file\n")
(legacy / "_reserved").write_bytes(b"untracked underscore metadata\n")
(legacy / "untracked").write_bytes(b"untracked non-underscore file\n")

project = synthetic / "project-no-version" / ".osc"
shutil.copytree(upstream / "project", project)
(project / "_osclib_version").unlink()
(project / "project-local").write_bytes(b"not a pristine package file\n")

scm = synthetic / "scm" / ".osc"
shutil.copytree(upstream / "commit", scm)
(scm / "_files").unlink()
(scm / "_scm").write_bytes(b"https://example.com/project.git\n")

for src in synthetic.iterdir():
    shutil.move(src / ".osc", upstream / src.name)

for src in upstream.iterdir():
    checkout = work / "checkout" / src.name
    shutil.copytree(src, checkout / ".osc")
    Store(checkout)
    shutil.move(checkout / ".osc", work / "v2" / src.name)
PY

cp -R "$work/upstream" "$work/v2" "$fixtures/"
