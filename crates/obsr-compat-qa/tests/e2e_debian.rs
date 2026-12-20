//! Check the debian acceptance gate without a live cluster.

use std::path::Path;
use std::process::Command;

mod lifecycle;

#[test]
fn debian_cannot_use_rpm_waivers_or_insecure_bootstrap() -> anyhow::Result<()> {
    lifecycle::check_bootstrap("debian")
}

#[test]
fn debian_auth_failure_is_fatal_even_with_default_pending_file() -> anyhow::Result<()> {
    lifecycle::check_auth_failure("debian", "debian.restrict")
}

#[test]
fn debian_index_checks_package_scoped_build_provenance() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let oracle = Path::new(env!("CARGO_MANIFEST_DIR")).join("e2e/fixtures/debian/oracle");
    let script = r#"
from pathlib import Path
from sys import argv

from index import build_artifacts, check_build, filename


def rejects(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError(f"{function.__name__} accepted {args!r}")


root = Path(argv[1])
manifest = root / "build.tsv"
app, lib, name = "obsr-app", "obsr-lib", "_buildenv"
app_row = f"{app}\t{name}\n"
rows = app_row + f"{lib}\t{name}\n"
manifest.write_text(rows)

# Equal lengths ensure that a swapped payload fails on content.
for package, payload in ((app, b"first"), (lib, b"other")):
    for tree in ("build", "published"):
        directory = root / tree / package
        directory.mkdir(parents=True)
        (directory / name).write_bytes(payload)

artifacts = build_artifacts(root)
published_app = root / "published" / app / name
published_lib = root / "published" / lib / name
check_build(published_app, app, artifacts)
check_build(published_lib, lib, artifacts)
rejects(check_build, published_app, lib, artifacts)
rejects(check_build, published_lib, app, artifacts)

(root / "build" / lib / name).unlink()
manifest.write_text(app_row)
rejects(check_build, published_app, lib, build_artifacts(root))

for invalid_rows in (
    rows + app_row,
    f"{app}\tnested/artifact\n",
    f"{app}\t.hidden\n",
    f"{app}\t\n",
    f"unknown-package\t{name}\n",
):
    manifest.write_text(invalid_rows)
    rejects(build_artifacts, root)

filename("obsr-app_1.0_amd64.deb")
rejects(filename, name)
"#;
    let output = Command::new("python3")
        .current_dir(oracle)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", script])
        .arg(root.path())
        .output()?;
    assert!(
        output.status.success(),
        "Debian index oracle regression failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
