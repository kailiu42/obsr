// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded Debian source and build artifact declaration verification.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fs::File;
use std::io::{Read, Seek};
use std::str;

use anyhow::{Context, Result, ensure};
use md5::Md5;
use obsr_proto::dataplane::validate_result_name;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::manifest::is_debian_orig_signature;

// Bound both an individual control file and the total declarations retained per job.
const MAX_DECLARATION_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_DECLARATION_BYTES: u64 = 16 * MAX_DECLARATION_BYTES;
const ARTIFACT_BUFFER_BYTES: usize = 64 * 1024;

const SIGNED_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";

/// Verify a source recipe and return only the attachment names declared by it.
///
/// The caller opens only named objects from the trusted source input set.
///
/// # Errors
///
/// Fails for malformed declarations, missing or mismatched files, I/O errors,
/// or if `progress` returns an error.
pub fn verify_source(
    recipe: &str,
    mut open: impl FnMut(&str) -> Result<File>,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<Vec<String>> {
    ensure!(recipe.ends_with(".dsc"), "Debian recipe is not a .dsc");
    let file = open(recipe)?;
    let mut contents = Vec::new();
    read_declaration(&file, MAX_DECLARATION_BYTES, &mut contents, &mut progress)
        .with_context(|| format!("reading Debian declaration {recipe}"))?;
    let records = parse_declaration(&contents, DeclarationKind::Dsc, false)
        .with_context(|| format!("parsing Debian declaration {recipe}"))?;
    let mut buffer = vec![0; ARTIFACT_BUFFER_BYTES];
    let mut attachments = Vec::with_capacity(records.references.len());
    for (&name, reference) in &records.references {
        ensure!(
            source_attachment(name),
            "invalid Debian source attachment: {name}"
        );
        ensure!(
            reference.checksums[Checksum::Sha256 as usize].is_some(),
            "missing SHA-256 for {name}"
        );
        if let Some(archive) = name.strip_suffix(".asc") {
            ensure!(
                records.references.contains_key(archive),
                "missing upstream archive for {name}"
            );
        }
        verify_artifact(&open(name)?, reference, &mut buffer, &mut progress)
            .with_context(|| format!("verifying Debian artifact {name}"))?;
        attachments.push(name.to_owned());
    }
    Ok(attachments)
}

fn source_attachment(name: &str) -> bool {
    if name.ends_with(".asc") {
        return is_debian_orig_signature(name);
    }
    [
        ".tar",
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.lzma",
        ".tar.zst",
        ".diff.gz",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

/// Verify Debian declarations against caller-opened output files.
///
/// Strict mode requires a complete dpkg build and returns its source package
/// name. Legacy mode checks `.changes` and `.dsc` declarations without imposing
/// native artifact closure and returns `None`. Verified files are rewound on
/// success.
///
/// # Errors
///
/// Fails if declarations are unsafe, inconsistent, or reference missing or mismatched artifacts,
/// required sources are not declared by a `.dsc`, I/O fails, or `progress` returns an error.
pub fn verify_outputs(
    files: &mut BTreeMap<String, File>,
    required_dsc_sources: &BTreeSet<String>,
    strict: bool,
    progress: impl FnMut() -> Result<()>,
) -> Result<Option<String>> {
    verify_outputs_with(files, required_dsc_sources, strict, Ok, progress)
}

/// Verify legacy Debian outputs without keeping every staged file open.
///
/// `open` must open the file represented by each locator without following
/// aliases. Locators are looked up by staged name, not built from declarations.
///
/// # Errors
///
/// Fails if a required artifact cannot be opened or read, or if legacy
/// declarations are malformed, inconsistent, or do not match the artifacts.
pub fn verify_legacy_outputs<T>(
    files: &BTreeMap<String, T>,
    required_dsc_sources: &BTreeSet<String>,
    open: impl FnMut(&T) -> Result<File>,
) -> Result<()> {
    verify_outputs_with(files, required_dsc_sources, false, open, || Ok(())).map(|_| ())
}

fn verify_outputs_with<'a, T, F: Borrow<File>>(
    files: &'a BTreeMap<String, T>,
    required_dsc_sources: &BTreeSet<String>,
    strict: bool,
    mut open: impl FnMut(&'a T) -> Result<F>,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<Option<String>> {
    let mut contents = Vec::new();
    let mut remaining = MAX_TOTAL_DECLARATION_BYTES;
    let mut references = BTreeMap::<&str, OutputReference>::new();
    let mut kinds_seen = [false; 3];
    let mut source = None;
    for (declaration, locator) in files {
        let kind = if declaration.ends_with(".changes") {
            DeclarationKind::Changes
        } else if declaration.ends_with(".dsc") {
            DeclarationKind::Dsc
        } else if strict && declaration.ends_with(".buildinfo") {
            DeclarationKind::Buildinfo
        } else {
            continue;
        };
        if strict {
            ensure!(
                !std::mem::replace(&mut kinds_seen[kind as usize], true),
                "multiple Debian .{} declarations",
                kind.extension()
            );
        }

        contents.clear();
        open(locator)
            .and_then(|file| {
                read_declaration(
                    file.borrow(),
                    remaining.min(MAX_DECLARATION_BYTES),
                    &mut contents,
                    &mut progress,
                )
            })
            .with_context(|| format!("reading Debian declaration {declaration}"))?;
        remaining -= contents.len() as u64;
        let records = parse_declaration(&contents, kind, strict)
            .with_context(|| format!("parsing Debian declaration {declaration}"))?;
        if strict {
            let name = records.source.context("missing Source field")?;
            ensure!(
                name.len() >= 2
                    && name.as_bytes()[0].is_ascii_alphanumeric()
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'+' | b'-' | b'.')
                    }),
                "invalid Debian Source field in {declaration}"
            );
            ensure!(
                source.as_deref().is_none_or(|source| source == name),
                "conflicting Debian Source field in {declaration}"
            );
            source.get_or_insert_with(|| name.to_owned());
        }
        for (name, reference) in records.references {
            let (staged, _) = referenced_entry(declaration, name, files)?;
            match references.entry(staged.as_str()) {
                Entry::Vacant(entry) => {
                    entry.insert(OutputReference {
                        reference,
                        declared_by: kind.bit(),
                    });
                }
                Entry::Occupied(mut entry) => {
                    let item = entry.get_mut();
                    item.reference
                        .merge(reference)
                        .with_context(|| format!("{declaration} conflicts on artifact {name}"))?;
                    item.declared_by |= kind.bit();
                }
            }
        }
    }

    if strict {
        for kind in DeclarationKind::ALL {
            ensure!(
                kinds_seen[kind as usize],
                "missing Debian .{} declaration",
                kind.extension()
            );
        }
        verify_closure(files.keys().map(String::as_str), &references)?;
    }
    for name in required_dsc_sources
        .iter()
        .filter(|name| !name.ends_with(".dsc"))
        .chain(files.keys().filter(|name| name.ends_with(".asc")))
    {
        ensure!(
            references
                .get(name.as_str())
                .is_some_and(|item| item.declared_by & DeclarationKind::Dsc.bit() != 0),
            "source artifact {name} is not declared by a .dsc"
        );
    }
    if !references.is_empty() {
        let mut buffer = vec![0; ARTIFACT_BUFFER_BYTES];
        for (name, item) in references {
            open(&files[name])
                .and_then(|file| {
                    verify_artifact(file.borrow(), &item.reference, &mut buffer, &mut progress)
                })
                .with_context(|| format!("verifying Debian artifact {name}"))?;
        }
    }
    Ok(source)
}

fn referenced_entry<'a, T>(
    declaration: &str,
    name: &str,
    files: &'a BTreeMap<String, T>,
) -> Result<(&'a String, &'a T)> {
    // Never construct a filesystem path from an untrusted declaration.
    ensure!(name != declaration, "{declaration} references itself");
    files
        .get_key_value(name)
        .with_context(|| format!("{declaration} references missing artifact {name}"))
}

fn verify_closure<'a>(
    names: impl Iterator<Item = &'a str>,
    references: &BTreeMap<&str, OutputReference>,
) -> Result<()> {
    let changes = DeclarationKind::Changes.bit();
    let buildinfo = DeclarationKind::Buildinfo.bit();
    let dsc = DeclarationKind::Dsc.bit();
    let mut binary_seen = false;
    for name in names {
        let expected = if name.ends_with(".changes") {
            0
        } else if name.ends_with(".dsc") {
            changes | buildinfo
        } else if name.ends_with(".buildinfo") {
            changes
        } else if [".deb", ".udeb", ".ddeb"]
            .into_iter()
            .any(|suffix| name.ends_with(suffix))
        {
            binary_seen = true;
            changes | buildinfo
        } else {
            ensure!(
                source_attachment(name),
                "unexpected Debian source attachment {name}"
            );
            if let Some(archive) = name.strip_suffix(".asc") {
                ensure!(
                    is_debian_orig_signature(name)
                        && references
                            .get(archive)
                            .is_some_and(|item| item.declared_by & dsc != 0),
                    "unexpected Debian source signature {name}"
                );
            }
            // dpkg-genbuildinfo lists the .dsc and binaries, not the source
            // attachments, which dpkg-genchanges includes with -sa.
            changes | dsc
        };
        let actual = references.get(name).map_or(0, |item| item.declared_by);
        for kind in DeclarationKind::ALL {
            ensure!(
                expected & kind.bit() == 0 || actual & kind.bit() != 0,
                "artifact {name} is not declared by .{}",
                kind.extension()
            );
            ensure!(
                expected & kind.bit() != 0 || actual & kind.bit() == 0,
                "unexpected artifact {name} in .{}",
                kind.extension()
            );
        }
    }
    ensure!(binary_seen, "missing Debian binary package");
    Ok(())
}

fn read_declaration(
    mut file: &File,
    limit: u64,
    contents: &mut Vec<u8>,
    progress: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    progress()?;
    ensure!(
        file.metadata()?.len() <= limit,
        "Debian declaration size limit exceeded"
    );
    file.rewind()?;
    (&mut file).take(limit + 1).read_to_end(contents)?;
    ensure!(
        contents.len() as u64 <= limit,
        "Debian declaration size limit exceeded"
    );
    file.rewind()?;
    Ok(())
}

#[derive(Clone, Copy)]
enum DeclarationKind {
    Changes,
    Dsc,
    Buildinfo,
}

impl DeclarationKind {
    const ALL: [Self; 3] = [Self::Changes, Self::Dsc, Self::Buildinfo];

    fn extension(self) -> &'static str {
        match self {
            Self::Changes => "changes",
            Self::Dsc => "dsc",
            Self::Buildinfo => "buildinfo",
        }
    }

    fn base_field(self) -> &'static str {
        match self {
            Self::Buildinfo => "Checksums-Md5",
            Self::Changes | Self::Dsc => "Files",
        }
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy)]
enum Checksum {
    Md5,
    Sha1,
    Sha256,
}

impl Checksum {
    const ALL: [Self; 3] = [Self::Md5, Self::Sha1, Self::Sha256];

    fn field(self, kind: DeclarationKind) -> &'static str {
        match self {
            Self::Md5 if matches!(kind, DeclarationKind::Buildinfo) => "checksums-md5",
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
        Ok(())
    }
}

struct OutputReference {
    reference: Reference,
    declared_by: u8,
}

struct Declaration<'a> {
    references: BTreeMap<&'a str, Reference>,
    source: Option<&'a str>,
}

fn parse_declaration(
    contents: &[u8],
    kind: DeclarationKind,
    strict: bool,
) -> Result<Declaration<'_>> {
    let contents = str::from_utf8(contents).context("declaration is not UTF-8")?;
    let (fields, source) = checksum_fields(contents, kind, strict)?;
    let mut references = BTreeMap::new();
    let base_field = kind.base_field();
    for (checksum, field) in Checksum::ALL.into_iter().zip(fields) {
        let field_name = checksum.field(kind);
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
            let name =
                if matches!(kind, DeclarationKind::Changes) && matches!(checksum, Checksum::Md5) {
                    words.nth(2)
                } else {
                    words.next()
                }
                .context("missing filename or required columns")?;
            ensure!(words.next().is_none(), "extra columns in {field_name}");
            ensure!(!name.contains('/'), "not a flat artifact name: {name:?}");
            validate_result_name(name)?;

            let digest = checksum
                .decode(hex)
                .with_context(|| format!("invalid {field_name} checksum for {name}"))?;
            let reference = if matches!(checksum, Checksum::Md5) {
                references.entry(name).or_insert(Reference {
                    size,
                    checksums: [None; 3],
                })
            } else {
                references
                    .get_mut(name)
                    .with_context(|| format!("{name} is absent from {base_field}"))?
            };
            ensure!(
                reference.size == size,
                "inconsistent sizes for {name} in {field_name}"
            );
            ensure!(
                reference.checksums[checksum as usize]
                    .replace(digest)
                    .is_none(),
                "duplicate {name} in {field_name}"
            );
        }
        ensure!(
            rows.len() == references.len(),
            "{field_name} and {base_field} list different artifacts"
        );
    }
    Ok(Declaration { references, source })
}

type ChecksumFields<'a> = [Option<Vec<&'a str>>; 3];

fn checksum_fields(
    contents: &str,
    kind: DeclarationKind,
    strict: bool,
) -> Result<(ChecksumFields<'_>, Option<&str>)> {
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
    let mut source = None;
    let mut source_field = false;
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
            ensure!(!source_field, "invalid continuation of Source field");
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
        source_field = strict && normalized == "source";
        if source_field {
            source = Some(value.trim_matches([' ', '\t']));
        }
        current = Checksum::ALL
            .iter()
            .position(|checksum| normalized == checksum.field(kind));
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
    ensure!(fields[0].is_some(), "missing {} field", kind.base_field());
    for (checksum, field) in Checksum::ALL.into_iter().zip(&fields) {
        let field_name = checksum.field(kind);
        ensure!(!strict || field.is_some(), "missing {field_name} field");
        ensure!(
            field.as_ref().is_none_or(|rows| !rows.is_empty()),
            "empty {field_name} field"
        );
    }
    Ok((fields, source))
}

fn verify_artifact(
    mut file: &File,
    reference: &Reference,
    buffer: &mut [u8],
    progress: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    let mut remaining = reference.size;
    ensure!(
        file.metadata()?.len() == remaining,
        "declared size does not match file size"
    );
    file.rewind()?;

    let [md5, sha1, sha256] = reference.checksums;
    let mut md5 = DigestCheck::<Md5>::new(md5);
    let mut sha1 = DigestCheck::<Sha1>::new(sha1);
    let mut sha256 = DigestCheck::<Sha256>::new(sha256);
    loop {
        progress()?;
        let count = file.read(buffer)?;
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
    file.rewind()?;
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
    use std::{fs, path::Path};

    use super::*;

    const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
    const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SOURCE: &str = "demo_1.orig.tar.xz";
    const SIGNATURE: &str = "demo_1.orig.tar.xz.asc";

    fn stage(root: &Path, entries: &[(&str, &[u8])]) -> BTreeMap<String, File> {
        entries
            .iter()
            .map(|&(name, contents)| {
                let path = root.join(name);
                fs::write(&path, contents).expect("write staged artifact");
                (
                    name.to_owned(),
                    File::open(path).expect("open staged artifact"),
                )
            })
            .collect()
    }

    fn verify(files: &mut BTreeMap<String, File>, dsc_sources: &BTreeSet<String>) -> Result<()> {
        verify_outputs(files, dsc_sources, false, || Ok(())).map(|_| ())
    }

    fn changes(name: &str, size: u64, md5: &str, sha1: &str, sha256: &str) -> String {
        format!(
            "Format: 1.8\nChecksums-Sha256:\n {sha256} {size} {name}\n\
             Files:\n {md5} {size} devel optional {name}\nChecksums-Sha1:\n {sha1} {size} {name}\n"
        )
    }

    #[test]
    fn verifies_unsigned_changes_and_clear_signed_source_declarations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let changes = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let dsc = format!(
            "{SIGNED_MESSAGE}\r\nHash: SHA256\r\n\r\nFormat: 3.0 (quilt)\r\n\
             Files:\r\n {MD5_ABC} 3 {SOURCE}\r\n {MD5_ABC} 3 {SIGNATURE}\r\n\
             {SIGNATURE_BEGIN}\r\n\r\nc2ln\r\n{SIGNATURE_END}\r\n"
        );
        let mut files = stage(
            dir.path(),
            &[
                (SOURCE, b"abc"),
                (SIGNATURE, b"abc"),
                ("demo.changes", changes.as_bytes()),
                ("demo.dsc", dsc.as_bytes()),
            ],
        );
        verify(&mut files, &BTreeSet::from([SOURCE.to_owned()]))?;
        assert_eq!(fs::read(dir.path().join("demo.dsc"))?, dsc.as_bytes());
        Ok(())
    }

    #[test]
    fn checks_every_listed_digest_and_actual_file_size() -> Result<()> {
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
            let mut files = stage(
                dir.path(),
                &[(binary, b"abc"), ("demo.changes", text.as_bytes())],
            );
            let error = verify(&mut files, &BTreeSet::new()).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        Ok(())
    }

    #[test]
    fn hashes_the_whole_artifact_across_read_boundaries() -> Result<()> {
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
        let mut files = stage(
            dir.path(),
            &[(binary, &payload), ("demo.changes", text.as_bytes())],
        );
        verify(&mut files, &BTreeSet::new())?;
        Ok(())
    }

    #[test]
    fn rejects_missing_artifacts_and_traversal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for (name, expected) in [
            (SOURCE, "references missing artifact"),
            ("../outside", "not a flat artifact name"),
            ("/etc/passwd", "not a flat artifact name"),
            (".", "dot segment"),
        ] {
            let dsc = format!("Files:\n {MD5_ABC} 3 {name}\n");
            let mut files = stage(dir.path(), &[("demo.dsc", dsc.as_bytes())]);
            let error = verify(&mut files, &BTreeSet::new()).unwrap_err();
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
            let error = parse_declaration(dsc.as_bytes(), DeclarationKind::Dsc, false)
                .err()
                .expect("invalid declaration");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[test]
    fn rejects_conflicting_checksums_across_declarations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let changes = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let dsc = format!("Files:\n 00000000000000000000000000000000 3 {SOURCE}\n");
        let mut files = stage(
            dir.path(),
            &[
                (SOURCE, b"abc"),
                ("demo.changes", changes.as_bytes()),
                ("demo.dsc", dsc.as_bytes()),
            ],
        );
        let error = verify(&mut files, &BTreeSet::new()).unwrap_err();
        assert!(format!("{error:#}").contains("conflicting declared checksums"));
        Ok(())
    }

    #[test]
    fn rejects_source_links_and_upstream_signatures_not_declared_by_dsc() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let text = changes(SOURCE, 3, MD5_ABC, SHA1_ABC, SHA256_ABC);
        let mut files = stage(
            dir.path(),
            &[(SOURCE, b"abc"), ("demo.changes", text.as_bytes())],
        );
        let error = verify(&mut files, &BTreeSet::from([SOURCE.to_owned()])).unwrap_err();
        assert!(format!("{error:#}").contains("not declared by a .dsc"));

        let mut files = stage(dir.path(), &[(SIGNATURE, b"abc")]);
        let error = verify(&mut files, &BTreeSet::new()).unwrap_err();
        assert!(format!("{error:#}").contains("not declared by a .dsc"));
        Ok(())
    }

    #[test]
    fn rejects_oversized_declarations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut files = stage(dir.path(), &[("demo.dsc", b"")]);
        fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("demo.dsc"))?
            .set_len(MAX_DECLARATION_BYTES + 1)?;
        let error = verify(&mut files, &BTreeSet::new()).unwrap_err();
        assert!(format!("{error:#}").contains("size limit exceeded"));
        Ok(())
    }

    #[test]
    fn verifies_only_declared_sources_and_rewinds_them() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dsc =
            format!("Files:\n {MD5_ABC} 3 {SOURCE}\nChecksums-Sha256:\n {SHA256_ABC} 3 {SOURCE}\n");
        let mut files = stage(
            dir.path(),
            &[
                ("demo.dsc", dsc.as_bytes()),
                (SOURCE, b"abc"),
                ("unrelated.dsc", b"not a declaration"),
            ],
        );
        files
            .get_mut(SOURCE)
            .context("source file")?
            .seek_relative(2)?;
        assert_eq!(
            verify_source(
                "demo.dsc",
                |name| files[name].try_clone().map_err(Into::into),
                || Ok(())
            )?,
            [SOURCE.to_owned()]
        );
        let mut bytes = Vec::new();
        files
            .get_mut(SOURCE)
            .context("source file")?
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"abc");
        Ok(())
    }

    #[test]
    fn rejects_missing_source_attachment_and_wrong_digest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let wrong_sha256 = "0".repeat(64);
        let dsc = format!(
            "Files:\n {MD5_ABC} 3 {SOURCE}\nChecksums-Sha256:\n {wrong_sha256} 3 {SOURCE}\n"
        );
        let mut files = stage(dir.path(), &[("demo.dsc", dsc.as_bytes())]);
        let open = |files: &BTreeMap<String, File>, name: &str| -> Result<File> {
            Ok(files
                .get(name)
                .with_context(|| format!("recipe references missing artifact {name}"))?
                .try_clone()?)
        };
        let error = verify_source("demo.dsc", |name| open(&files, name), || Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("references missing artifact"));
        files.extend(stage(dir.path(), &[(SOURCE, b"abc")]));
        let error = verify_source("demo.dsc", |name| open(&files, name), || Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("declared SHA-256 does not match"));
        Ok(())
    }

    fn native_declaration(kind: DeclarationKind, entries: &[(&str, &[u8])]) -> String {
        use std::fmt::Write;

        let mut declaration = String::from("Source: demo\n");
        for checksum in Checksum::ALL {
            writeln!(declaration, "{}:", checksum.field(kind)).unwrap();
            for &(name, bytes) in entries {
                let digest = match checksum {
                    Checksum::Md5 => hex::encode(Md5::digest(bytes)),
                    Checksum::Sha1 => hex::encode(Sha1::digest(bytes)),
                    Checksum::Sha256 => hex::encode(Sha256::digest(bytes)),
                };
                let extra = if matches!(kind, DeclarationKind::Changes)
                    && matches!(checksum, Checksum::Md5)
                {
                    "devel optional "
                } else {
                    ""
                };
                writeln!(declaration, " {digest} {} {extra}{name}", bytes.len()).unwrap();
            }
        }
        declaration
    }

    #[test]
    fn verifies_native_closure_and_rejects_undeclared_binary() -> Result<()> {
        const DEB: &str = "demo_1_amd64.deb";
        const DSC: &str = "demo_1.dsc";
        const BUILDINFO: &str = "demo_1_amd64.buildinfo";
        const CHANGES: &str = "demo_1_amd64.changes";

        let dir = tempfile::tempdir()?;
        let dsc = native_declaration(DeclarationKind::Dsc, &[(SOURCE, b"upstream")]);
        let buildinfo = native_declaration(
            DeclarationKind::Buildinfo,
            &[(DSC, dsc.as_bytes()), (DEB, b"binary")],
        );
        let changes = native_declaration(
            DeclarationKind::Changes,
            &[
                (DSC, dsc.as_bytes()),
                (BUILDINFO, buildinfo.as_bytes()),
                (SOURCE, b"upstream"),
                (DEB, b"binary"),
            ],
        );
        let mut files = stage(
            dir.path(),
            &[
                (DSC, dsc.as_bytes()),
                (BUILDINFO, buildinfo.as_bytes()),
                (CHANGES, changes.as_bytes()),
                (SOURCE, b"upstream"),
                (DEB, b"binary"),
            ],
        );
        let required = BTreeSet::new();
        assert_eq!(
            verify_outputs(&mut files, &required, true, || Ok(()))?.as_deref(),
            Some("demo")
        );
        let omitted = "demo-extra_1_amd64.deb";
        files.extend(stage(dir.path(), &[(omitted, b"binary")]));
        let error = verify_outputs(&mut files, &required, true, || Ok(())).unwrap_err();
        assert!(error.to_string().contains(omitted), "{error:#}");
        files.remove(omitted);
        fs::write(dir.path().join(SOURCE), b"UPSTREAM")?;
        let error = verify_outputs(&mut files, &required, true, || Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("declared MD5 does not match"));
        Ok(())
    }
}
