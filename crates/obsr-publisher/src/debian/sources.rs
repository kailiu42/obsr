//! Debian source control declarations, independent of the referenced files.

use std::borrow::Cow;
use std::collections::{BTreeMap, btree_map::Entry};
use std::fs::File;
use std::io::Read;
use std::str;

use anyhow::{Context, Result, bail, ensure};

use super::{Fields, field, parse};

/// Maximum `.dsc` size, including any cleartext signature envelope.
pub(crate) const MAX_DSC_BYTES: u64 = 1024 * 1024;
const SIGNED_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIGNATURE_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";
const FILES: &str = "Files";
const SHA1: &str = "Checksums-Sha1";
const SHA256: &str = "Checksums-Sha256";
const SHA512: &str = "Checksums-Sha512";

/// The control stanza and exact declared set of files belonging to a `.dsc`.
#[derive(Debug)]
pub(crate) struct Source {
    pub(crate) fields: Fields,
    pub(crate) references: BTreeMap<String, Reference>,
}

/// Declared length and digests (normalized to lowercase) of one referenced file.
#[derive(Debug)]
pub(crate) struct Reference {
    pub(crate) size: u64,
    pub(crate) sha256: String,
    pub(crate) md5: String,
    pub(crate) sha1: Option<String>,
    pub(crate) sha512: Option<String>,
}

/// Reads one source declaration from an already opened file.
///
/// # Errors
///
/// Fails on oversized or malformed input or inconsistent reference declarations.
/// The caller must verify the referenced files; upstream signature armor alone
/// does not authenticate the declaration.
pub(crate) fn read(file: File) -> Result<Source> {
    read_declaration(file)
}

fn read_declaration(reader: impl Read) -> Result<Source> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DSC_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading .dsc")?;
    ensure!(bytes.len() as u64 <= MAX_DSC_BYTES, ".dsc exceeds 1 MiB");
    let text = str::from_utf8(&bytes).context(".dsc is not UTF-8")?;
    let cleartext = cleartext(text)?;
    let fields = parse(cleartext.as_bytes())?;

    ensure!(
        valid_package(field(&fields, "Source")?),
        "invalid .dsc Source"
    );
    ensure!(
        valid_version(field(&fields, "Version")?),
        "invalid .dsc Version"
    );
    let references = references(&fields)?;
    Ok(Source { fields, references })
}

pub(super) fn valid_package(name: &str) -> bool {
    name.len() >= 2
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        })
}

pub(super) fn valid_version(version: &str) -> bool {
    let (version, has_epoch) = if let Some((epoch, version)) = version.split_once(':') {
        if epoch.is_empty() || !epoch.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        (version, true)
    } else {
        (version, false)
    };
    let upstream = if let Some((upstream, revision)) = version.rsplit_once('-') {
        if revision.is_empty()
            || !revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'~'))
        {
            return false;
        }
        upstream
    } else {
        version
    };
    upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && upstream.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'+' | b'.' | b'~' | b'-')
                || (has_epoch && byte == b':')
        })
}

fn cleartext(text: &str) -> Result<Cow<'_, str>> {
    let mut lines = text.split_inclusive('\n');
    let first = lines.next().unwrap_or_default();
    if armor_line(first) != SIGNED_MESSAGE {
        return Ok(Cow::Borrowed(text));
    }

    let mut start = first.len();
    loop {
        let raw = lines.next().context("unterminated .dsc cleartext header")?;
        start += raw.len();
        let line = armor_line(raw);
        if line.is_empty() {
            break;
        }
        ensure!(
            line.strip_prefix("Hash: ").is_some_and(|value| {
                value.split(',').all(|algorithm| {
                    let algorithm = algorithm.trim_matches([' ', '\t']);
                    !algorithm.is_empty()
                        && algorithm
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            }),
            "invalid .dsc cleartext header"
        );
    }

    let mut end = start;
    let mut unescaped = None::<String>;
    while let Some(raw) = lines.next() {
        if armor_line(raw) == SIGNATURE_BEGIN {
            check_signature_armor(lines)?;
            return Ok(match unescaped {
                Some(payload) => Cow::Owned(payload),
                None => Cow::Borrowed(&text[start..end]),
            });
        }
        if let Some(line) = raw.strip_prefix("- ") {
            unescaped
                .get_or_insert_with(|| text[start..end].to_owned())
                .push_str(line);
        } else {
            ensure!(!raw.starts_with('-'), "unescaped dash in .dsc cleartext");
            if let Some(payload) = &mut unescaped {
                payload.push_str(raw);
            }
        }
        end += raw.len();
    }
    bail!("missing .dsc cleartext signature")
}

fn armor_line(raw: &str) -> &str {
    let line = raw
        .strip_suffix('\n')
        .map_or(raw, |line| line.strip_suffix('\r').unwrap_or(line));
    line.trim_end_matches([' ', '\t'])
}

// Check the envelope, not the signature packet or its authenticity.
fn check_signature_armor<'a>(mut lines: impl Iterator<Item = &'a str>) -> Result<()> {
    loop {
        let line = armor_line(lines.next().context("unterminated .dsc signature header")?);
        if line.is_empty() {
            break;
        }
        ensure!(
            line.split_once(": ").is_some_and(|(key, value)| {
                !key.is_empty()
                    && key.bytes().all(|byte| byte.is_ascii_graphic())
                    && !value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() && byte != b'\t')
            }),
            "invalid .dsc signature header"
        );
    }

    let mut has_payload = false;
    while let Some(raw) = lines.next() {
        let line = armor_line(raw);
        if line == SIGNATURE_END {
            ensure!(has_payload, "empty .dsc signature");
            ensure!(
                lines.all(|raw| armor_line(raw).is_empty()),
                "trailing data after .dsc signature"
            );
            return Ok(());
        }
        ensure!(
            !line.is_empty()
                && line.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
                }),
            "invalid .dsc signature armor"
        );
        has_payload |= !line.starts_with('=');
    }
    bail!("unterminated .dsc signature")
}

struct Row<'a> {
    name: &'a str,
    digest: &'a str,
    size: u64,
}

fn rows<'a>(
    value: &'a str,
    column: &'static str,
    hex_len: usize,
) -> Result<impl Iterator<Item = Result<Row<'a>>>> {
    let rows = value
        .strip_prefix('\n')
        .filter(|rows| !rows.is_empty())
        .with_context(|| format!(".dsc {column} requires indented checksum rows"))?;
    Ok(rows.lines().map(move |line| {
        let mut words = line.split_ascii_whitespace();
        let (Some(digest), Some(size), Some(name), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            bail!("expected checksum, size and filename in .dsc {column}");
        };
        ensure!(
            digest.len() == hex_len && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid .dsc {column} checksum for {name:?}"
        );
        ensure!(
            size.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid .dsc {column} size for {name:?}"
        );
        let size = size
            .parse()
            .with_context(|| format!("invalid .dsc {column} size for {name:?}"))?;
        // Use the worker's flat result-name character set; hidden names cannot be published.
        ensure!(
            name.len() <= 255
                && !name.starts_with('.')
                && name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'.' | b'_' | b'+' | b'~' | b'@' | b':' | b'-')
                }),
            "unsafe filename in .dsc {column}: {name:?}"
        );
        Ok(Row { name, digest, size })
    }))
}

fn references(fields: &Fields) -> Result<BTreeMap<String, Reference>> {
    for name in fields.keys() {
        ensure!(
            !name
                .get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Checksums-"))
                || [SHA1, SHA256, SHA512]
                    .iter()
                    .any(|field| name.eq_ignore_ascii_case(field)),
            "unsupported .dsc checksum field {name}"
        );
    }

    let mut md5 = BTreeMap::new();
    for row in rows(field(fields, FILES)?, FILES, 32)? {
        let Row { name, digest, size } = row?;
        match md5.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert((size, digest));
            }
            Entry::Occupied(_) => bail!("duplicate {name:?} in .dsc {FILES}"),
        }
    }

    let mut references = BTreeMap::new();
    for row in rows(field(fields, SHA256)?, SHA256, 64)? {
        let Row { name, digest, size } = row?;
        let (md5_size, md5_digest) = md5.remove(name).with_context(|| {
            format!("{name:?} is absent from .dsc {FILES} or repeated in {SHA256}")
        })?;
        ensure!(size == md5_size, "inconsistent .dsc sizes for {name:?}");
        references.insert(
            name.to_owned(),
            Reference {
                size,
                md5: md5_digest.to_ascii_lowercase(),
                sha256: digest.to_ascii_lowercase(),
                sha1: None,
                sha512: None,
            },
        );
    }
    ensure!(
        md5.is_empty(),
        ".dsc {FILES} and {SHA256} name different files"
    );
    add_checksum(fields, &mut references, SHA1, 40, |item| &mut item.sha1)?;
    add_checksum(fields, &mut references, SHA512, 128, |item| {
        &mut item.sha512
    })?;
    Ok(references)
}

fn add_checksum(
    fields: &Fields,
    references: &mut BTreeMap<String, Reference>,
    column: &'static str,
    hex_len: usize,
    checksum: impl Fn(&mut Reference) -> &mut Option<String>,
) -> Result<()> {
    let Some((_, value)) = fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(column))
    else {
        return Ok(());
    };
    let mut matched = 0;
    for row in rows(value, column, hex_len)? {
        let Row { name, digest, size } = row?;
        let item = references
            .get_mut(name)
            .with_context(|| format!("{name:?} in .dsc {column} is absent from {FILES}"))?;
        ensure!(size == item.size, "inconsistent .dsc sizes for {name:?}");
        let target = checksum(item);
        ensure!(target.is_none(), "duplicate {name:?} in .dsc {column}");
        *target = Some(digest.to_ascii_lowercase());
        matched += 1;
    }
    ensure!(
        matched == references.len(),
        ".dsc {FILES} and {column} name different files"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DSC: &str = "\
Format: 3.0 (quilt)
sOurCe: pkg
Version: 2:1.0~rc1-1
Build-Depends: debhelper,
 pkg-config
Files:
 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 17 pkg_1.0~rc1.orig.tar.xz
 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 31 pkg_1.0~rc1-1.debian.tar.xz
Checksums-Sha256:
 DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD 31 pkg_1.0~rc1-1.debian.tar.xz
 cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc 17 pkg_1.0~rc1.orig.tar.xz
";
    const ORIG: &str = "pkg_1.0~rc1.orig.tar.xz";
    const DEBIAN: &str = "pkg_1.0~rc1-1.debian.tar.xz";
    const BASE64_LINE: &str = "iQIzBAEBCAAdFiEE";

    #[test]
    fn reads_plain_dsc_with_reordered_lists_and_optional_checksums() {
        let dsc = format!(
            "{DSC}checksums-sha1:\n\t{} 17 {ORIG}\n {} 31 {DEBIAN}\n\
             Checksums-Sha512:\n {} 31 {DEBIAN}\n {} 17 {ORIG}\n",
            "e".repeat(40),
            "a".repeat(40),
            "b".repeat(128),
            "f".repeat(128)
        );
        let source = read_declaration(dsc.as_bytes()).unwrap();
        let orig = &source.references[ORIG];
        let debian = &source.references[DEBIAN];
        assert_eq!(orig.size, 17);
        assert_eq!(orig.md5, "a".repeat(32));
        assert_eq!(orig.sha256, "c".repeat(64));
        assert_eq!(orig.sha1.as_deref(), Some("e".repeat(40).as_str()));
        assert_eq!(orig.sha512.as_deref(), Some("f".repeat(128).as_str()));
        assert_eq!(debian.size, 31);
        assert_eq!(debian.sha256, "d".repeat(64));
    }

    #[test]
    fn reads_crlf_cleartext_and_reverses_dash_escaping() {
        let cleartext = DSC
            .replace("sOurCe: pkg", "- sOurCe: pkg \t")
            .replace(" pkg-config", "-  pkg-config");
        let dsc = format!(
            "{SIGNED_MESSAGE}\nHash: SHA256\n\n{cleartext}\
             {SIGNATURE_BEGIN}\n\n{BASE64_LINE}\n{SIGNATURE_END}\n"
        )
        .replace('\n', "\r\n");
        let source = read_declaration(dsc.as_bytes()).unwrap();
        assert_eq!(field(&source.fields, "Source").unwrap(), "pkg");
        assert_eq!(field(&source.fields, "Version").unwrap(), "2:1.0~rc1-1");
        assert_eq!(
            field(&source.fields, "Build-Depends").unwrap(),
            "debhelper,\n pkg-config"
        );
        assert_eq!(source.references[ORIG].sha1, None);
        assert_eq!(source.references[ORIG].sha512, None);
    }

    #[test]
    fn rejects_malformed_or_injected_cleartext() {
        for dsc in [
            format!("{SIGNED_MESSAGE}\nHash: SHA256\n\n{DSC}"),
            format!("{SIGNED_MESSAGE}\nHash: SHA256\n{DSC}"),
            format!(
                "{SIGNED_MESSAGE}\nKey: value\n\n{DSC}{SIGNATURE_BEGIN}\n\n{BASE64_LINE}\n{SIGNATURE_END}\n"
            ),
            format!("{SIGNED_MESSAGE}\n\n{DSC}{SIGNATURE_BEGIN}\n\n{BASE64_LINE}\n"),
            format!("{SIGNED_MESSAGE}\n\n{DSC}{SIGNATURE_BEGIN}\n\n{SIGNATURE_END}\n"),
            format!(
                "{SIGNED_MESSAGE}\n\n{DSC}{SIGNATURE_BEGIN}\n\n{BASE64_LINE}\n{SIGNATURE_END}\nSource: injected\n"
            ),
            format!(
                "{SIGNED_MESSAGE}\n\n{DSC}\nSource: extra\n{SIGNATURE_BEGIN}\n\n{BASE64_LINE}\n{SIGNATURE_END}\n"
            ),
        ] {
            assert!(read_declaration(dsc.as_bytes()).is_err(), "{dsc:?}");
        }
    }

    #[test]
    fn rejects_missing_or_invalid_source_identity() {
        for (old, new) in [
            ("sOurCe: pkg\n", ""),
            ("Version: 2:1.0~rc1-1\n", ""),
            ("sOurCe: pkg", "Source: pkg (1.0)"),
            ("sOurCe: pkg", "Source: ../pkg"),
            ("sOurCe: pkg", "Source: Pkg"),
            ("Version: 2:1.0~rc1-1", "Version: v:1.0"),
            ("Version: 2:1.0~rc1-1", "Version: 2:"),
            ("Version: 2:1.0~rc1-1", "Version: 1.0-"),
            ("Version: 2:1.0~rc1-1", "Version: 2:1.0\n -1"),
        ] {
            let dsc = DSC.replace(old, new);
            assert!(read_declaration(dsc.as_bytes()).is_err(), "{dsc:?}");
        }
    }

    #[test]
    fn rejects_unsafe_reference_names() {
        for name in [
            "../orig.tar.gz",
            "/orig.tar.gz",
            "dir/orig.tar.gz",
            "dir\\orig.tar.gz",
            "%2e%2e%2forig.tar.gz",
            ".",
            "..",
            ".hidden.tar.gz",
            "a b.tar.gz",
            "orig.tar.gz#query",
            &"a".repeat(256),
        ] {
            let dsc = DSC.replace(ORIG, name);
            assert!(read_declaration(dsc.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn rejects_inconsistent_or_malformed_reference_rows() {
        let (files, sha256) = DSC.split_once("Checksums-Sha256:\n").unwrap();
        let (prefix, md5) = files.split_once("Files:\n").unwrap();
        let md5_orig = md5.lines().next().unwrap();
        let sha256_orig = sha256.lines().last().unwrap();
        for dsc in [
            files.to_owned(),
            format!("{prefix}Checksums-Sha256:\n{sha256}"),
            format!("{prefix}Files:\nChecksums-Sha256:\n{sha256}"),
            format!("{prefix}Files:{md5}Checksums-Sha256:\n{sha256}"),
            format!("{prefix}Files:\n{md5}{md5_orig}\nChecksums-Sha256:\n{sha256}"),
            format!("{DSC}{sha256_orig}\n"),
            DSC.replace(&format!("{sha256_orig}\n"), ""),
            DSC.replace(sha256_orig, &sha256_orig.replace(ORIG, "other.tar.gz")),
            DSC.replace(sha256_orig, &sha256_orig.replace("17", "18")),
            DSC.replace(md5_orig, &md5_orig.replacen('a', "g", 1)),
            DSC.replace(md5_orig, &md5_orig.replacen('a', "", 1)),
            DSC.replace(md5_orig, &md5_orig.replace("17", "18446744073709551616")),
            DSC.replace(md5_orig, &md5_orig.replace("17", "+17")),
            format!("{DSC}checksums-sha256:\n{sha256_orig}\n"),
            format!("{DSC}Checksums-Other:\n 00 17 {ORIG}\n"),
            format!("{DSC}Checksums-Sha1:\n {} 17 {ORIG}\n", "a".repeat(40)),
            format!(
                "{DSC}Checksums-Sha512:\n {} 17 {ORIG}\n {} 17 {ORIG}\n",
                "a".repeat(128),
                "a".repeat(128)
            ),
        ] {
            assert!(read_declaration(dsc.as_bytes()).is_err(), "{dsc:?}");
        }
    }

    #[test]
    fn bounds_the_entire_declaration() {
        let mut dsc = DSC.to_owned();
        let value = "x".repeat(220_000);
        for field in ["Upstream-A", "Upstream-B", "Upstream-C", "Upstream-D"] {
            dsc.push_str(field);
            dsc.push_str(": ");
            dsc.push_str(&value);
            dsc.push('\n');
        }
        dsc.push_str("Upstream-E: ");
        dsc.extend(std::iter::repeat_n(
            'x',
            MAX_DSC_BYTES as usize - dsc.len() - 1,
        ));
        dsc.push('\n');
        assert_eq!(
            read_declaration(dsc.as_bytes()).unwrap().references[ORIG].size,
            17
        );
        dsc.push('\n');
        assert_eq!(
            read_declaration(dsc.as_bytes()).unwrap_err().to_string(),
            ".dsc exceeds 1 MiB"
        );
    }
}
