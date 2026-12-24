use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process::{ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail, ensure};

use super::{MAX_MEMBER_SIZE, module, newc};

enum Kind {
    Module,
    Pe,
}

struct Target<'a> {
    path: &'a str,
    pending: Option<Kind>,
}

type Targets<'a> = BTreeMap<&'a [u8], Target<'a>>;

pub(super) fn verify(
    mut input: impl BufRead,
    cert: &Path,
    rpm_dir: &Path,
    sbverify: &OsStr,
    mut rpm_command: impl FnMut(&Path) -> Command,
) -> Result<()> {
    let mut manifest = String::new();
    input.read_to_string(&mut manifest)?;
    let mut packages = BTreeMap::<&str, Targets<'_>>::new();
    for row in manifest.split_terminator('\n') {
        let mut fields = row.split('\t');
        let kind = match fields.next() {
            Some("module") => Kind::Module,
            Some("pe") => Kind::Pe,
            _ => bail!("invalid target type: {row}"),
        };
        let base = fields.next().context("missing target RPM basename")?;
        let name = fields.next().context("missing target payload path")?;
        // The shell has already checked membership in the expected repacked RPM set.
        ensure!(
            base.ends_with(".rpm") && !base.contains('/'),
            "invalid target RPM basename: {base}"
        );
        let path = name
            .strip_prefix('/')
            .with_context(|| format!("invalid target payload path: {name}"))?;
        ensure!(
            fields.next().is_none()
                && path.split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_+@.:-".contains(&b))
                }),
            "invalid target payload path: {name}"
        );
        ensure!(
            packages
                .entry(base)
                .or_default()
                .insert(
                    path.as_bytes(),
                    Target {
                        path: name,
                        pending: Some(kind),
                    },
                )
                .is_none(),
            "duplicate target: {base}:{name}"
        );
    }
    ensure!(!packages.is_empty(), "no targets to verify");

    for (base, mut targets) in packages {
        with_stdout(&mut rpm_command(&rpm_dir.join(base)), |stdout| {
            verify_package(stdout, &mut targets, cert, sbverify)
        })
        .with_context(|| format!("verify targets in {base}"))?;
    }
    Ok(())
}

fn verify_package(
    input: ChildStdout,
    targets: &mut Targets<'_>,
    cert: &Path,
    sbverify: &OsStr,
) -> Result<()> {
    let mut reader = newc::Reader::new(BufReader::new(input));
    while let Some(header) = reader.next()? {
        let name = header.name.strip_prefix(b"./").unwrap_or(header.name);
        let size = header.size;
        let Some(target) = targets.get_mut(name) else {
            reader.copy_body(size, &mut io::sink())?;
            continue;
        };
        let path = target.path;
        let kind = target
            .pending
            .take()
            .with_context(|| format!("duplicate payload member {path}"))?;
        ensure!(
            header.mode & 0o170000 == 0o100000 && header.links == 1 && size != 0,
            "{path}: expected a nonempty single-link regular file"
        );
        ensure!(size <= MAX_MEMBER_SIZE, "{path}: member exceeds size limit");
        let mut file = tempfile::NamedTempFile::new()?;
        reader
            .copy_body(size, &mut file)
            .with_context(|| format!("extract {path}"))?;
        verify_target(kind, path, file.path(), cert, sbverify)
            .with_context(|| format!("verify {path}"))?;
    }
    if let Some(target) = targets.values().find(|target| target.pending.is_some()) {
        bail!("missing payload member {}", target.path);
    }
    Ok(())
}

fn verify_target(kind: Kind, path: &str, file: &Path, cert: &Path, sbverify: &OsStr) -> Result<()> {
    match kind {
        Kind::Module => {
            let (decompressor, args): (&str, &[&str]) = if path.ends_with(".ko.xz") {
                ("xz", &["-dc"])
            } else if path.ends_with(".ko.gz") {
                ("gzip", &["-dc"])
            } else if path.ends_with(".ko.zst") {
                ("zstd", &["-qdc"])
            } else if path.ends_with(".ko") || path.ends_with(".mod") {
                return module::verify(cert, file);
            } else {
                bail!("unsupported module path: {path}");
            };
            let mut expanded = tempfile::NamedTempFile::new()?;
            with_stdout(
                Command::new(decompressor).args(args).arg("--").arg(file),
                |mut stdout| {
                    io::copy(&mut (&mut stdout).take(MAX_MEMBER_SIZE), &mut expanded)?;
                    ensure!(
                        stdout.read(&mut [0])? == 0,
                        "decompressed module exceeds size limit"
                    );
                    Ok(())
                },
            )?;
            module::verify(cert, expanded.path())
        }
        Kind::Pe => {
            let status = Command::new(sbverify)
                .arg("--cert")
                .arg(cert)
                .arg(file)
                .stdin(Stdio::null())
                .status()
                .context("run PE signature verifier")?;
            ensure!(
                status.success(),
                "PE signature verifier exited with {status}"
            );
            Ok(())
        }
    }
}

fn with_stdout(
    command: &mut Command,
    consume: impl FnOnce(ChildStdout) -> Result<()>,
) -> Result<()> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    let result = consume(child.stdout.take().expect("child stdout was piped"));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    result?;
    let program = command.get_program();
    let status = status.with_context(|| format!("wait for {program:?}"))?;
    ensure!(status.success(), "{program:?} exited with {status}");
    Ok(())
}
