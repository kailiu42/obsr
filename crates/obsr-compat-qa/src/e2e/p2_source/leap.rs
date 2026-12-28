use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use roxmltree::Document;
use tokio::process::Command;
use tokio::time::timeout;

const TOP: &str = "dracut-059+suse.732.g39fc900f5";
const MEMBER: &str = "docs/README.generic";
const OBSCPIO: &str = "dracut-059+suse.732.g39fc900f5.obscpio";
const MTIME: u32 = 1_788_953_017;
pub(super) const INSTALLED: &str = "/usr/share/obsr-p2-leap/README.generic";
pub(super) const PAYLOAD: &[u8] =
    include_bytes!("../../../tests/fixtures/p2-source/leap/README.generic");
const OBSINFO: &[u8] = include_bytes!("../../../tests/fixtures/p2-source/leap/dracut.obsinfo");
const SERVICE: &str = include_str!("../../../tests/fixtures/p2-source/leap/service.xml");
const SPEC: &str = include_str!("../../../tests/fixtures/p2-source/leap/leap.spec.in");

#[derive(Clone, Copy)]
pub(super) enum Format {
    Zstd,
    Xz,
    Gzip,
}

impl Format {
    pub(super) const ALL: [Self; 3] = [Self::Zstd, Self::Xz, Self::Gzip];

    pub(super) const fn suffix(self) -> &'static str {
        match self {
            Self::Zstd => "zst",
            Self::Xz => "xz",
            Self::Gzip => "gz",
        }
    }

    pub(super) fn archive(self) -> String {
        format!("{TOP}.tar.{}", self.suffix())
    }

    const fn codec(self) -> (&'static str, &'static [u8]) {
        match self {
            Self::Zstd => ("--zstd", b"\x28\xb5\x2f\xfd"),
            Self::Xz => ("--xz", b"\xfd7zXZ\0"),
            Self::Gzip => ("--gzip", b"\x1f\x8b\x08"),
        }
    }

    pub(super) async fn verify_archive(self, archive: &Path) -> Result<()> {
        ensure!(
            archive.file_name().and_then(|name| name.to_str()) == Some(self.archive().as_str()),
            "{} has the wrong source archive name",
            archive.display()
        );
        let (codec, magic) = self.codec();
        let mut header = [0; 6];
        File::open(archive)
            .with_context(|| format!("missing source archive {}", archive.display()))?
            .read_exact(&mut header[..magic.len()])?;
        ensure!(
            header.starts_with(magic),
            "{} has the wrong compression format",
            archive.display()
        );

        let member = format!("{TOP}/{MEMBER}");
        let top = format!("{TOP}/");
        let docs = format!("{TOP}/docs/");
        let listing = tar(archive, codec, "-tvf", None).await?;
        let mut entries = std::str::from_utf8(&listing)?
            .lines()
            .map(|line| {
                let mut fields = line.split_whitespace();
                let kind = fields.next().context("missing tar entry mode")?.as_bytes()[0];
                let name = fields.nth(4).context("missing tar entry name")?;
                ensure!(
                    fields.next().is_none(),
                    "unexpected tar entry metadata: {line}"
                );
                Ok((name, kind))
            })
            .collect::<Result<Vec<_>>>()?;
        entries.sort_unstable();
        ensure!(
            entries
                == [
                    (top.as_str(), b'd'),
                    (docs.as_str(), b'd'),
                    (member.as_str(), b'-')
                ],
            "{} has unexpected tar members: {entries:?}",
            archive.display()
        );
        let bytes = tar(archive, codec, "-xOf", Some(&member)).await?;
        ensure!(bytes == PAYLOAD, "unexpected contents of {member}");
        Ok(())
    }
}

async fn tar(path: &Path, codec: &str, op: &str, member: Option<&str>) -> Result<Vec<u8>> {
    let mut command = Command::new("tar");
    command
        .env_remove("TAR_OPTIONS")
        .env("LC_ALL", "C")
        .args([codec, op])
        .arg(path)
        .kill_on_drop(true);
    if let Some(member) = member {
        command.arg("--").arg(member);
    }
    let output = timeout(Duration::from_secs(30), command.output())
        .await
        .context("timed out inspecting source tar")??;
    ensure!(
        output.status.success(),
        "cannot inspect {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr).trim_end(),
    );
    Ok(output.stdout)
}

pub(super) fn package(format: Format) -> String {
    format!("obsr-p2-leap-{}", format.suffix())
}

pub(super) fn inputs(format: Format) -> Result<[(String, Vec<u8>); 4]> {
    let spec = SPEC
        .replace("@PACKAGE@", &package(format))
        .replace("@TOP@", TOP)
        .replace("@FORMAT@", format.suffix());
    Ok([
        (
            "_service".to_owned(),
            SERVICE.replace("@FORMAT@", format.suffix()).into_bytes(),
        ),
        ("dracut.obsinfo".to_owned(), OBSINFO.to_vec()),
        (OBSCPIO.to_owned(), obscpio()?),
        (format!("{}.spec", package(format)), spec.into_bytes()),
    ])
}

fn obscpio() -> Result<Vec<u8>> {
    let dir = format!("{TOP}/docs");
    let file = format!("{TOP}/{MEMBER}");
    let mut archive = Vec::new();
    for (inode, (path, mode, links, data)) in [
        (TOP, 0o40755, 3, &[][..]),
        (dir.as_str(), 0o40755, 2, &[][..]),
        (file.as_str(), 0o100644, 1, PAYLOAD),
        ("TRAILER!!!", 0, 1, &[][..]),
    ]
    .into_iter()
    .enumerate()
    {
        archive.extend_from_slice(b"070701");
        for field in [
            inode,
            mode,
            0,
            0,
            links,
            MTIME as usize,
            data.len(),
            0,
            0,
            0,
            0,
            path.len() + 1,
            0,
        ] {
            write!(archive, "{field:08x}")?;
        }
        archive.extend_from_slice(path.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(data);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive.resize(archive.len().next_multiple_of(512), 0);
    Ok(archive)
}

pub(super) fn verify_installed(name: &str, bytes: &[u8]) -> Result<()> {
    // rpm2cpio uses a leading ./ for installed paths.
    ensure!(
        name.strip_prefix('.').unwrap_or(name) == INSTALLED,
        "unexpected binary RPM member {name}"
    );
    ensure!(bytes == PAYLOAD, "wrong contents of installed {INSTALLED}");
    Ok(())
}

pub(super) struct RpmNames<'a> {
    pub(super) binary: &'a str,
    pub(super) source: &'a str,
}

pub(super) fn rpm_names<'a>(
    format: Format,
    files: impl IntoIterator<Item = &'a str>,
) -> Result<RpmNames<'a>> {
    let prefix = format!("{}-1.0-", package(format));
    let mut binary = None;
    let mut source = None;
    for name in files {
        let Some(release) = name.strip_prefix(&prefix) else {
            continue;
        };
        let selected = if let Some(release) = release.strip_suffix(".noarch.rpm") {
            Some((&mut binary, release))
        } else {
            release
                .strip_suffix(".src.rpm")
                .map(|release| (&mut source, release))
        };
        let Some((slot, release)) = selected else {
            continue;
        };
        ensure!(
            !release.is_empty()
                && release
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._+~".contains(&byte)),
            "invalid RPM artifact filename {name}"
        );
        ensure!(
            slot.replace((name, release)).is_none(),
            "duplicate RPM artifact for {prefix}"
        );
    }
    let (binary, binary_release) = binary.context("missing binary RPM artifact")?;
    let (source, source_release) = source.context("missing source RPM artifact")?;
    ensure!(
        binary_release == source_release,
        "source and binary RPM releases differ"
    );
    Ok(RpmNames { binary, source })
}

pub(super) fn revision_job(
    history: &str,
    package: &str,
    revision: &str,
    md5: &str,
) -> Result<Option<(u64, String)>> {
    let doc = Document::parse(history)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("jobhistlist"), "not an OBS job history");
    let Some(job) = root.children().rfind(|node| {
        node.has_tag_name("jobhist")
            && node.attribute("package") == Some(package)
            && node.attribute("rev") == Some(revision)
            && node.attribute("srcmd5") == Some(md5)
    }) else {
        return Ok(None);
    };
    let count = job
        .attribute("bcnt")
        .context("job has no build count")?
        .parse()?;
    let status = job.attribute("code").context("job has no result code")?;
    Ok(Some((count, status.into())))
}
