use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str;

use anyhow::{Context, Result, ensure};
use md5::Md5;
use obsr_proto::dataplane::validate_result_name;
use rustix::fs::OFlags;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncReadExt;

// Bound both an individual control file and the total declarations retained per job.
const MAX_DECLARATION_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_DECLARATION_BYTES: u64 = 16 * MAX_DECLARATION_BYTES;
const ARTIFACT_BUFFER_BYTES: usize = 64 * 1024;

const SIGNED_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";

/// Verify declarations against the staged artifacts without modifying their bytes.
///
/// # Errors
///
/// Fails if declarations are unsafe, inconsistent, or reference missing or mismatched artifacts,
/// or if a linked or deduplicated source or upstream signature is not declared by a `.dsc`.
pub(super) async fn verify(
    files: &BTreeMap<String, PathBuf>,
    dsc_sources: &BTreeSet<String>,
) -> Result<()> {
    let mut contents = Vec::new();
    let mut remaining = MAX_TOTAL_DECLARATION_BYTES;
    let mut references = BTreeMap::<&str, Reference>::new();
    for (declaration, path) in files {
        let changes = declaration.ends_with(".changes");
        if !changes && !declaration.ends_with(".dsc") {
            continue;
        }

        contents.clear();
        read_declaration(path, remaining.min(MAX_DECLARATION_BYTES), &mut contents)
            .await
            .with_context(|| format!("reading Debian declaration {declaration}"))?;
        remaining -= contents.len() as u64;
        let records = str::from_utf8(&contents)
            .context("declaration is not UTF-8")
            .and_then(|text| parse_declaration(text, changes))
            .with_context(|| format!("parsing Debian declaration {declaration}"))?;
        for (name, mut reference) in records {
            ensure!(
                name != declaration.as_str(),
                "{declaration} references itself"
            );
            // Never construct a filesystem path from an untrusted declaration.
            let (staged, _) = files
                .get_key_value(name)
                .with_context(|| format!("{declaration} references missing artifact {name}"))?;
            reference.source = !changes;
            match references.entry(staged.as_str()) {
                Entry::Vacant(entry) => {
                    entry.insert(reference);
                }
                Entry::Occupied(mut entry) => {
                    entry
                        .get_mut()
                        .merge(reference)
                        .with_context(|| format!("{declaration} conflicts on artifact {name}"))?;
                }
            }
        }
    }

    for name in dsc_sources
        .iter()
        .filter(|name| !name.ends_with(".dsc"))
        .chain(files.keys().filter(|name| name.ends_with(".asc")))
    {
        ensure!(
            references
                .get(name.as_str())
                .is_some_and(|item| item.source),
            "source artifact {name} is not declared by a .dsc"
        );
    }
    if !references.is_empty() {
        let mut buffer = vec![0; ARTIFACT_BUFFER_BYTES];
        for (name, reference) in references {
            verify_artifact(&files[name], reference, &mut buffer)
                .await
                .with_context(|| format!("verifying Debian artifact {name}"))?;
        }
    }
    Ok(())
}

async fn open_staged(path: &Path) -> Result<(File, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .await?;
    let metadata = file.metadata().await?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe staged artifact"
    );
    Ok((file, metadata.len()))
}

async fn read_declaration(path: &Path, limit: u64, contents: &mut Vec<u8>) -> Result<()> {
    let (file, len) = open_staged(path).await?;
    ensure!(len <= limit, "Debian declaration size limit exceeded");
    file.take(limit + 1).read_to_end(contents).await?;
    ensure!(
        contents.len() as u64 <= limit,
        "Debian declaration size limit exceeded"
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Checksum {
    Md5,
    Sha1,
    Sha256,
}

impl Checksum {
    const ALL: [Self; 3] = [Self::Md5, Self::Sha1, Self::Sha256];

    fn field(self) -> &'static str {
        match self {
            Self::Md5 => "files",
            Self::Sha1 => "checksums-sha1",
            Self::Sha256 => "checksums-sha256",
        }
    }

    fn bytes(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn decode(self, hex: &str) -> Result<[u8; 32]> {
        ensure!(hex.len() == self.bytes() * 2, "invalid checksum length");
        let mut digest = [0; 32];
        for (out, &[hi, lo]) in digest.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            *out = hex_digit(hi)? << 4 | hex_digit(lo)?;
        }
        Ok(digest)
    }
}

fn hex_digit(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => anyhow::bail!("invalid hexadecimal checksum"),
    }
}

struct Reference {
    size: u64,
    checksums: [Option<[u8; 32]>; 3],
    source: bool,
}

impl Reference {
    fn merge(&mut self, other: Self) -> Result<()> {
        ensure!(self.size == other.size, "conflicting declared sizes");
        for (stored, new) in self.checksums.iter_mut().zip(other.checksums) {
            if let Some(new) = new {
                ensure!(
                    stored.is_none_or(|stored| stored == new),
                    "conflicting declared checksums"
                );
                *stored = Some(new);
            }
        }
        self.source |= other.source;
        Ok(())
    }
}

fn parse_declaration(contents: &str, changes: bool) -> Result<BTreeMap<&str, Reference>> {
    let fields = checksum_fields(contents)?;
    let mut references = BTreeMap::<_, Reference>::new();
    for (checksum, field) in Checksum::ALL.into_iter().zip(fields) {
        let Some(rows) = field else { continue };
        for line in &rows {
            let mut words = line.split([' ', '\t']).filter(|word| !word.is_empty());
            let hex = words.next().context("missing checksum")?;
            let size = words.next().context("missing file size")?;
            ensure!(
                size.bytes().all(|byte| byte.is_ascii_digit()),
                "invalid declared file size"
            );
            let size = size.parse::<u64>().context("invalid declared file size")?;
            let name = if changes && matches!(checksum, Checksum::Md5) {
                words.nth(2)
            } else {
                words.next()
            }
            .context("missing filename or required columns")?;
            ensure!(
                words.next().is_none(),
                "extra columns in {}",
                checksum.field()
            );
            ensure!(!name.contains('/'), "not a flat artifact name: {name:?}");
            validate_result_name(name)?;

            let digest = checksum
                .decode(hex)
                .with_context(|| format!("invalid {} checksum for {name}", checksum.field()))?;
            let reference = if matches!(checksum, Checksum::Md5) {
                references.entry(name).or_insert(Reference {
                    size,
                    checksums: [None; 3],
                    source: false,
                })
            } else {
                references
                    .get_mut(name)
                    .with_context(|| format!("{name} is absent from Files"))?
            };
            ensure!(
                reference.size == size,
                "inconsistent sizes for {name} in {}",
                checksum.field()
            );
            ensure!(
                reference.checksums[checksum as usize]
                    .replace(digest)
                    .is_none(),
                "duplicate {name} in {}",
                checksum.field()
            );
        }
        ensure!(
            rows.len() == references.len(),
            "{} and Files list different artifacts",
            checksum.field()
        );
    }
    Ok(references)
}

fn checksum_fields(contents: &str) -> Result<[Option<Vec<&str>>; 3]> {
    ensure!(
        !contents
            .bytes()
            .any(|byte| { byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t') }),
        "control character in Debian declaration"
    );
    let mut lines = contents.lines().peekable();
    let signed = lines.next_if_eq(&SIGNED_MESSAGE).is_some();
    if signed {
        loop {
            let header = lines.next().context("unterminated clear-signed header")?;
            if header.is_empty() {
                break;
            }
            ensure!(
                header
                    .strip_prefix("Hash: ")
                    .is_some_and(|hash| !hash.is_empty()),
                "invalid clear-signed header"
            );
        }
    }

    let mut fields: [Option<Vec<&str>>; 3] = [None, None, None];
    let mut seen = BTreeSet::new();
    let mut current = None;
    let mut ended = false;
    let mut signature_found = false;
    while let Some(line) = lines.next() {
        // Check framing only: this upstream signature does not authenticate project results.
        if signed && line == SIGNATURE_BEGIN {
            ensure!(
                lines.by_ref().any(|line| line == SIGNATURE_END) && lines.all(str::is_empty),
                "unterminated signature or trailing data in clear-signed declaration"
            );
            signature_found = true;
            break;
        }
        ensure!(!line.contains('\r'), "invalid line ending in declaration");
        if line.trim_matches([' ', '\t']).is_empty() {
            ended |= !seen.is_empty();
            continue;
        }
        ensure!(!ended, "more than one stanza in declaration");
        if line.starts_with([' ', '\t']) {
            ensure!(!seen.is_empty(), "continuation without a field");
            if let Some(rows) = current.and_then(|index: usize| fields[index].as_mut()) {
                rows.push(line);
            }
            continue;
        }

        let (field, value) = line.split_once(':').context("invalid declaration field")?;
        ensure!(
            !field.is_empty()
                && !field.starts_with(['#', '-'])
                && field.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid declaration field name"
        );
        let normalized = field.to_ascii_lowercase();
        current = Checksum::ALL
            .iter()
            .position(|kind| normalized == kind.field());
        ensure!(
            !normalized.starts_with("checksums-") || current.is_some(),
            "unsupported checksum field {field}"
        );
        ensure!(
            seen.insert(normalized),
            "duplicate declaration field {field}"
        );
        if let Some(index) = current {
            ensure!(
                value.trim_matches([' ', '\t']).is_empty(),
                "{field} requires indented checksum rows"
            );
            fields[index] = Some(Vec::new());
        }
    }
    ensure!(!signed || signature_found, "missing clear-signed signature");
    ensure!(fields[0].is_some(), "missing Files field");
    for (kind, field) in Checksum::ALL.into_iter().zip(&fields) {
        ensure!(
            field.as_ref().is_none_or(|rows| !rows.is_empty()),
            "empty {} field",
            kind.field()
        );
    }
    Ok(fields)
}

async fn verify_artifact(path: &Path, reference: Reference, buffer: &mut [u8]) -> Result<()> {
    let (mut file, size) = open_staged(path).await?;
    let mut remaining = reference.size;
    ensure!(size == remaining, "declared size does not match file size");

    let [md5, sha1, sha256] = reference.checksums;
    let mut md5 = DigestCheck::<Md5>::new(md5);
    let mut sha1 = DigestCheck::<Sha1>::new(sha1);
    let mut sha256 = DigestCheck::<Sha256>::new(sha256);
    loop {
        let count = file.read(buffer).await?;
        if count == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(count as u64)
            .context("artifact exceeds its declared size")?;
        let chunk = &buffer[..count];
        md5.update(chunk);
        sha1.update(chunk);
        sha256.update(chunk);
    }
    ensure!(remaining == 0, "artifact is shorter than its declared size");
    ensure!(md5.matches(), "declared MD5 does not match");
    ensure!(sha1.matches(), "declared SHA-1 does not match");
    ensure!(sha256.matches(), "declared SHA-256 does not match");
    Ok(())
}

struct DigestCheck<D>(Option<(D, [u8; 32])>);

impl<D: Digest> DigestCheck<D> {
    fn new(expected: Option<[u8; 32]>) -> Self {
        Self(expected.map(|expected| (D::new(), expected)))
    }

    fn update(&mut self, chunk: &[u8]) {
        if let Some((digest, _)) = &mut self.0 {
            digest.update(chunk);
        }
    }

    fn matches(self) -> bool {
        self.0.is_none_or(|(digest, expected)| {
            let actual = digest.finalize();
            actual[..] == expected[..actual.len()]
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
    const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SOURCE: &str = "demo_1.orig.tar.xz";
    const SIGNATURE: &str = "demo_1.orig.tar.xz.asc";

    fn stage(root: &Path, entries: &[(&str, &[u8])]) -> BTreeMap<String, PathBuf> {
        entries
            .iter()
            .map(|&(name, contents)| {
                let path = root.join(name);
                fs::write(&path, contents).expect("write staged artifact");
                (name.to_owned(), path)
            })
            .collect()
    }

    fn changes(name: &str, size: u64, md5: &str, sha1: &str, sha256: &str) -> String {
        format!(
            "Format: 1.8\nChecksums-Sha256:\n {sha256} {size} {name}\n\
             Files:\n {md5} {size} devel optional {name}\nChecksums-Sha1:\n {sha1} {size} {name}\n"
        )
    }

    #[tokio::test]
    async fn verifies_unsigned_changes_and_clear_signed_source_declarations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let changes = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let dsc = format!(
            "{SIGNED_MESSAGE}\r\nHash: SHA256\r\n\r\nFormat: 3.0 (quilt)\r\n\
             Files:\r\n {MD5_ABC} 3 {SOURCE}\r\n {MD5_ABC} 3 {SIGNATURE}\r\n\
             {SIGNATURE_BEGIN}\r\n\r\nc2ln\r\n{SIGNATURE_END}\r\n"
        );
        let files = stage(
            dir.path(),
            &[
                (SOURCE, b"abc"),
                (SIGNATURE, b"abc"),
                ("demo.changes", changes.as_bytes()),
                ("demo.dsc", dsc.as_bytes()),
            ],
        );
        verify(&files, &BTreeSet::from([SOURCE.to_owned()])).await?;
        assert_eq!(fs::read(&files["demo.dsc"])?, dsc.as_bytes());
        Ok(())
    }

    #[tokio::test]
    async fn checks_every_listed_digest_and_actual_file_size() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let binary = "demo_1_amd64.deb";
        for (size, md5, sha1, sha256, expected) in [
            (4, MD5_ABC, SHA1_ABC, SHA256_ABC, "declared size"),
            (
                3,
                "00000000000000000000000000000000",
                SHA1_ABC,
                SHA256_ABC,
                "MD5",
            ),
            (
                3,
                MD5_ABC,
                "0000000000000000000000000000000000000000",
                SHA256_ABC,
                "SHA-1",
            ),
            (
                3,
                MD5_ABC,
                SHA1_ABC,
                "0000000000000000000000000000000000000000000000000000000000000000",
                "SHA-256",
            ),
        ] {
            let text = changes(binary, size, md5, sha1, sha256);
            let files = stage(
                dir.path(),
                &[(binary, b"abc"), ("demo.changes", text.as_bytes())],
            );
            let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn hashes_the_whole_artifact_across_read_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let binary = "demo_1_amd64.deb";
        let payload = vec![b'a'; 1_000_000];
        let text = changes(
            binary,
            1_000_000,
            "7707d6ae4e027c70eea2a935c2296f21",
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        );
        let files = stage(
            dir.path(),
            &[(binary, &payload), ("demo.changes", text.as_bytes())],
        );
        verify(&files, &BTreeSet::new()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_missing_artifacts_and_traversal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for (name, expected) in [
            (SOURCE, "references missing artifact"),
            ("../outside", "not a flat artifact name"),
            ("/etc/passwd", "not a flat artifact name"),
            (".", "dot segment"),
        ] {
            let dsc = format!("Files:\n {MD5_ABC} 3 {name}\n");
            let files = stage(dir.path(), &[("demo.dsc", dsc.as_bytes())]);
            let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        Ok(())
    }

    #[test]
    fn rejects_conflicting_or_malformed_declarations() {
        for (extra, expected) in [
            (
                format!("fIlEs:\n {MD5_ABC} 3 {SOURCE}\n"),
                "duplicate declaration field",
            ),
            (format!(" {MD5_ABC} 3 {SOURCE}\n"), "duplicate"),
            (
                format!("Checksums-Sha1:\n {SHA1_ABC} 4 {SOURCE}\n"),
                "inconsistent sizes",
            ),
            (
                format!("Checksums-Sha1:\n {SHA1_ABC} 3 extra.tar.xz\n"),
                "absent from Files",
            ),
            ("Checksums-Sha256:\n".to_owned(), "empty checksums-sha256"),
            (
                "\nDescription: alternate stanza\n".to_owned(),
                "more than one stanza",
            ),
        ] {
            let dsc = format!("Files:\n {MD5_ABC} 3 {SOURCE}\n{extra}");
            let error = parse_declaration(&dsc, false)
                .err()
                .expect("invalid declaration");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[tokio::test]
    async fn rejects_conflicting_checksums_across_declarations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let changes = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let dsc = format!("Files:\n 00000000000000000000000000000000 3 {SOURCE}\n");
        let files = stage(
            dir.path(),
            &[
                (SOURCE, b"abc"),
                ("demo.changes", changes.as_bytes()),
                ("demo.dsc", dsc.as_bytes()),
            ],
        );
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("conflicting declared checksums"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_source_links_and_upstream_signatures_not_declared_by_dsc() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let text = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let files = stage(
            dir.path(),
            &[(SOURCE, b"abc"), ("demo.changes", text.as_bytes())],
        );
        let error = verify(&files, &BTreeSet::from([SOURCE.to_owned()]))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("not declared by a .dsc"));

        let files = stage(dir.path(), &[(SIGNATURE, b"abc")]);
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("not declared by a .dsc"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_declarations_and_aliased_artifacts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut files = stage(dir.path(), &[("demo.dsc", b"")]);
        let dsc = &files["demo.dsc"];
        fs::OpenOptions::new()
            .write(true)
            .open(dsc)?
            .set_len(MAX_DECLARATION_BYTES + 1)?;
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("size limit exceeded"));

        fs::write(dsc, format!("Files:\n {MD5_ABC} 3 {SOURCE}\n"))?;
        let target = dir.path().join("unstaged");
        fs::write(&target, b"abc")?;
        let path = dir.path().join(SOURCE);
        symlink(&target, &path)?;
        files.insert(SOURCE.to_owned(), path.clone());
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("verifying Debian artifact"));

        fs::remove_file(&path)?;
        fs::hard_link(&target, &path)?;
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("unsafe staged artifact"));
        Ok(())
    }
}
