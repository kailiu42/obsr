// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

use super::{Package, WorkerControl};

const MAX_DATABASE: u64 = 64 * 1024 * 1024;
const MAX_LINE: u64 = 16 * 1024;

pub(super) fn verify(root: &Path, packages: &[Package], worker: &WorkerControl<'_>) -> Result<()> {
    let database = File::from(openat2(
        File::open(root)?,
        "lib/apk/db/installed",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let meta = database.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_DATABASE,
        "invalid Alpine installed database"
    );
    verify_records(
        BufReader::new(database.take(MAX_DATABASE + 1)),
        packages.iter().map(|package| {
            let info = &package.info;
            (
                info.pkgname.as_str(),
                (info.pkgver.as_str(), info.arch.as_str()),
            )
        }),
        || worker.check_running(),
    )
    .context("verify Alpine installed database")
}

fn verify_records<'a>(
    mut input: impl BufRead,
    expected: impl IntoIterator<Item = (&'a str, (&'a str, &'a str))>,
    check_running: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut expected: HashMap<_, _> = expected.into_iter().collect();
    let mut line = Vec::new();
    let mut record = Record::default();
    let mut in_record = false;
    let mut bytes = 0;
    loop {
        check_running()?;
        line.clear();
        let read = (&mut input).take(MAX_LINE).read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        bytes += read as u64;
        ensure!(
            bytes <= MAX_DATABASE,
            "Alpine installed database exceeds size limit"
        );
        let line = line
            .strip_suffix(b"\n")
            .context("truncated or oversized Alpine installed record line")?;
        if line.is_empty() {
            ensure!(in_record, "empty Alpine installed package record");
            let name = record
                .name
                .as_deref()
                .context("missing installed Alpine package name")?;
            let (version, arch) = expected.remove(name).with_context(|| {
                format!("unexpected or duplicate installed Alpine package {name}")
            })?;
            ensure!(
                record.version.as_deref() == Some(version) && record.arch.as_deref() == Some(arch),
                "installed Alpine package {name} does not match expected version {version} and architecture {arch}"
            );
            record = Record::default();
            in_record = false;
        } else {
            in_record = true;
            record.add(line)?;
        }
    }
    ensure!(!in_record, "unterminated Alpine installed package record");
    ensure!(
        expected.is_empty(),
        "{} expected Alpine packages are missing from the installed database",
        expected.len()
    );
    Ok(())
}

#[derive(Default)]
struct Record {
    name: Option<String>,
    version: Option<String>,
    arch: Option<String>,
}

impl Record {
    fn add(&mut self, line: &[u8]) -> Result<()> {
        let [key, b':', value @ ..] = line else {
            anyhow::bail!("invalid Alpine installed record field");
        };
        let field = match key {
            b'P' => &mut self.name,
            b'V' => &mut self.version,
            b'A' => &mut self.arch,
            // apk can write a package record even if its files or script failed.
            b'f' => anyhow::bail!("apk marked an installed package as broken"),
            _ => return Ok(()),
        };
        ensure!(
            field.is_none() && !value.is_empty(),
            "duplicate or empty Alpine installed identity field"
        );
        *field = Some(std::str::from_utf8(value)?.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::verify_records;

    #[test]
    fn verify_apk_database_matches_exact_package_set() {
        let expected = [
            ("busybox", ("1.37.0-r24", "x86_64")),
            ("busybox-binsh", ("1.37.0-r24", "noarch")),
        ];
        let busybox = "P:busybox\nV:1.37.0-r24\nA:x86_64\nF:bin\nR:busybox\n\n";
        let binsh = "P:busybox-binsh\nV:1.37.0-r24\nA:noarch\nF:bin\nR:sh\n\n";
        let complete = format!("{busybox}{binsh}");
        let verify = |bytes: &str| verify_records(bytes.as_bytes(), expected, || Ok(()));
        assert!(verify(&complete).is_ok());
        assert!(verify(busybox).is_err());
        assert!(verify(&format!("{complete}{busybox}")).is_err());
        assert!(verify(&complete.replace("A:noarch", "A:x86_64")).is_err());
        assert!(verify(&complete.replace("V:1.37.0-r24", "V:1.37.0-r25")).is_err());
        assert!(verify(&complete.replace("R:sh\n", "R:sh\nf:s\n")).is_err());
        assert!(verify(&complete.replace("P:busybox\n", "P:busybox\nP:busybox\n")).is_err());
    }
}
