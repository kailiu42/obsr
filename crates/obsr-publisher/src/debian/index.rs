use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use md5::Md5;
use obsr_buildrecipe::recipe::deb::basearch;
use obsr_filestore::PublishedFormat;
use obsr_model::types::Prp;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

use super::{Fields, Group, Inputs, control, field, sources};

pub(crate) fn write(tree: &Path, prp: &Prp, instance: &str, mut inputs: Inputs) -> Result<()> {
    let mut architectures = inputs
        .architectures
        .iter()
        .map(|arch| std::str::from_utf8(basearch(Some(arch.as_str().as_bytes()))))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut packages = BufWriter::new(File::create_new(tree.join("Packages"))?);
    let mut sources = BufWriter::new(File::create_new(tree.join("Sources"))?);
    // A shared all/ or src/ target may have multiple live producers. Retain all
    // origins in the manifest, but emit its record once in stable path order.
    for group in &mut inputs.groups {
        group.companions.sort_unstable();
    }
    inputs
        .groups
        .sort_unstable_by(|a, b| a.target.cmp(&b.target));
    inputs
        .groups
        .dedup_by(|a, b| a.target == b.target && a.companions == b.companions);
    for group in &inputs.groups {
        let target = &group.target;
        if target.ends_with(".dsc") {
            source_record(tree, target, &group.companions, &mut sources)?;
        } else {
            ensure!(group.companions.is_empty(), "unexpected binary companions");
            let (arch, filename) = target
                .split_once('/')
                .context("missing Debian architecture")?;
            binary_record(tree, arch, filename, group, &mut packages)?;
            architectures.insert(arch);
        }
    }
    packages.flush()?;
    sources.flush()?;
    let mut indices = Vec::new();
    for name in ["Packages", "Sources"] {
        let compressed = format!("{name}.gz");
        let mut gzip = GzEncoder::new(
            File::create_new(tree.join(&compressed))?,
            Compression::default(),
        );
        io::copy(&mut File::open(tree.join(name))?, &mut gzip)?;
        gzip.finish()?;
        for path in [name.to_owned(), compressed] {
            indices.push((checksums(&tree.join(&path), false)?, path));
        }
    }
    let repo = prp.repository();
    let project = prp.project();
    ensure!(
        !instance.chars().any(char::is_control),
        "invalid Release origin"
    );
    let date = OffsetDateTime::now_utc().format(&Rfc2822)?;
    let mut release = BufWriter::new(File::create_new(tree.join("Release"))?);
    writeln!(
        release,
        "Archive: {repo}\nCodename: {repo}\nOrigin: obs://{instance}/{prp}\nLabel: {project}"
    )?;
    writeln!(
        release,
        "Architectures: {}\nDate: {date}",
        architectures.into_iter().collect::<Vec<_>>().join(" ")
    )?;
    write_checksums(&mut release, &indices, ["MD5Sum", "SHA1", "SHA256"])?;
    release.flush()?;
    Ok(())
}

fn binary_record(
    tree: &Path,
    arch: &str,
    filename: &str,
    group: &Group,
    out: &mut impl Write,
) -> Result<()> {
    let target = &group.target;
    let path = tree.join(target);
    let fields =
        control::binary(File::open(&path)?).with_context(|| format!("reading {target}"))?;
    let package = field(&fields, "Package")?;
    let version = field(&fields, "Version")?;
    ensure!(
        filename.split_once('_').is_some_and(|(name, rest)| {
            name == package
                && rest.rsplit_once('_').is_some_and(|(value, _)| {
                    value == super::filename_version(version) || value == version
                })
        }) && field(&fields, "Architecture")? == arch
            && sources::valid_package(package)
            && sources::valid_version(version),
        "invalid Debian identity for {target}"
    );
    if filename.ends_with(".ddeb") || PublishedFormat::Debian.is_debug_package(package) {
        return Ok(());
    }
    writeln!(out, "Package: {package}")?;
    write_fields(
        out,
        &fields,
        &[
            "Package", "Filename", "Size", "MD5sum", "SHA1", "SHA256", "SHA512",
        ],
    )?;
    writeln!(
        out,
        "Filename: {target}\nSize: {}\nSHA256: {}\n",
        group.size, group.sha256
    )?;
    Ok(())
}

fn source_record(
    tree: &Path,
    target: &str,
    companions: &[String],
    out: &mut impl Write,
) -> Result<()> {
    let source = sources::read(File::open(tree.join(target))?)?;
    ensure!(
        source.references.len() == companions.len(),
        "incomplete source group for {target}"
    );
    let mut files = Vec::with_capacity(companions.len() + 1);
    let name = target
        .strip_prefix("src/")
        .context("invalid source directory")?;
    files.push((checksums(&tree.join(target), false)?, name.to_owned()));
    for ((name, expected), path) in source.references.into_iter().zip(companions) {
        ensure!(
            path.strip_prefix("src/") == Some(&name),
            "wrong source companion for {target}"
        );
        let actual = checksums(&tree.join(path), expected.sha512.is_some())?;
        ensure!(
            expected.size == actual.size
                && expected.sha256 == actual.sha256
                && expected.md5 == actual.md5
                && expected.sha1.is_none_or(|value| value == actual.sha1)
                && expected.sha512 == actual.sha512,
            "source checksum mismatch for {path}"
        );
        files.push((actual, name));
    }
    writeln!(out, "Package: {}", field(&source.fields, "Source")?)?;
    write_fields(
        out,
        &source.fields,
        &[
            "Package",
            "Source",
            "Directory",
            "Files",
            "Checksums-Sha1",
            "Checksums-Sha256",
            "Checksums-Sha512",
        ],
    )?;
    writeln!(out, "Directory: src")?;
    write_checksums(out, &files, ["Files", "Checksums-Sha1", "Checksums-Sha256"])?;
    writeln!(out)?;
    Ok(())
}

fn write_fields(out: &mut impl Write, fields: &Fields, replaced: &[&str]) -> Result<()> {
    for (key, value) in fields {
        if !replaced.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            let space = if value.starts_with('\n') { "" } else { " " };
            writeln!(out, "{key}:{space}{value}")?;
        }
    }
    Ok(())
}

struct Checksums {
    size: u64,
    md5: String,
    sha1: String,
    sha256: String,
    sha512: Option<String>,
}

// MD5 and SHA-1 are compatibility fields only. Always compute SHA-256 too.
fn checksums(path: &Path, include_sha512: bool) -> Result<Checksums> {
    let mut file = File::open(path)?;
    let mut buffer = [0; 32768];
    let mut size = 0;
    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut sha512 = include_sha512.then(Sha512::new);
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        let bytes = &buffer[..n];
        md5.update(bytes);
        sha1.update(bytes);
        sha256.update(bytes);
        if let Some(hash) = &mut sha512 {
            hash.update(bytes);
        }
    }
    Ok(Checksums {
        size,
        md5: hex::encode(md5.finalize()),
        sha1: hex::encode(sha1.finalize()),
        sha256: hex::encode(sha256.finalize()),
        sha512: sha512.map(|hash| hex::encode(hash.finalize())),
    })
}

fn write_checksums(
    out: &mut impl Write,
    files: &[(Checksums, String)],
    labels: [&str; 3],
) -> Result<()> {
    for (index, label) in labels.into_iter().enumerate() {
        writeln!(out, "{label}:")?;
        for (sums, path) in files {
            let digest = [&sums.md5, &sums.sha1, &sums.sha256][index];
            writeln!(out, " {digest} {} {path}", sums.size)?;
        }
    }
    Ok(())
}
