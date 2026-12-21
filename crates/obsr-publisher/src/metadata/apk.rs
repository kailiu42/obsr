//! Native APK v2 indexes for verified packages in the private publication tree.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, GzBuilder, bufread::GzDecoder};
use obsr_storage_client::sign::apk::{ApkPublicKey, inspect_for_index, skip_index_signature};
use sha1::{Digest as _, Sha1};
use tar::{EntryType, Header};

pub(crate) const INDEX_NAME: &str = "APKINDEX.tar.gz";
const INDEX_MEMBER: &str = "APKINDEX";
const BLOCK: usize = 512;
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_CONTROL_LINES: usize = 16 * 1024;
const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_DESCRIPTION_BYTES: u64 = 64 * 1024;
const MAX_TAR_TAIL_BLOCKS: usize = 64 * 1024 / BLOCK;
// Allow for tar framing and compression overhead, while bounding work even if
// inflated output is small (for example, DEFLATE with many empty blocks).
const MAX_COMPRESSED_INDEX_BYTES: u64 = (MAX_INDEX_BYTES + MAX_INDEX_BYTES / 16) as u64;

/// Package inputs grouped by canonical APK architecture directory.
pub(crate) type Inputs = BTreeMap<String, Vec<Package>>;

/// A selected signed package linked at its published path relative to the tree.
#[derive(Debug)]
pub(crate) struct Package {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Verifies linked packages and writes one unsigned body per architecture.
///
/// The resulting absolute paths hold only the index body; the signer prepends
/// the signature member without changing those bytes.
///
/// # Errors
///
/// Fails on inconsistent paths, invalid package metadata, failed authentication,
/// oversized indexes, or I/O errors.
pub(crate) fn generate(tree: &Path, inputs: Inputs, key: &ApkPublicKey) -> Result<Vec<PathBuf>> {
    let tree = std::path::absolute(tree)?;
    let mut indexes = Vec::with_capacity(inputs.len());
    let mut text = String::new();
    let mut record = String::new();
    for (arch, mut packages) in inputs {
        let relative_dir = Path::new(&arch);
        ensure!(
            relative_dir.file_name() == Some(OsStr::new(&arch)),
            "invalid APK index directory {arch:?}"
        );
        let directory = tree.join(relative_dir);
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "APK architecture path is not a directory"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(&directory)?,
            Err(error) => return Err(error.into()),
        }
        packages.sort_by(|a, b| a.path.file_name().cmp(&b.path.file_name()));
        text.clear();
        let mut previous = None;
        for package in &packages {
            let filename = package.path.file_name();
            ensure!(
                previous.is_none() || previous != filename,
                "duplicate APK package path {}",
                package.path.display()
            );
            previous = filename;
            record.clear();
            append_package(&tree, &arch, package, key, &mut record)
                .with_context(|| format!("indexing APK package {}", package.path.display()))?;
            ensure!(
                record.len() <= MAX_INDEX_BYTES - text.len(),
                "APKINDEX for {arch} exceeds size limit"
            );
            text.push_str(&record);
        }
        let path = directory.join(INDEX_NAME);
        write_index(BufWriter::new(File::create_new(&path)?), &text)
            .with_context(|| format!("writing {}", path.display()))?;
        indexes.push(path);
    }
    Ok(indexes)
}

fn append_package(
    tree: &Path,
    arch: &str,
    package: &Package,
    key: &ApkPublicKey,
    record: &mut String,
) -> Result<()> {
    ensure!(
        package.path.parent() == Some(Path::new(arch)),
        "APK package is not directly under its architecture directory"
    );
    let filename = package
        .path
        .file_name()
        .and_then(OsStr::to_str)
        .context("APK package has no UTF-8 filename")?;
    let path = tree.join(&package.path);
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(metadata.is_file(), "APK package is not a regular file");
    ensure!(metadata.len() == package.size, "signed APK size mismatch");
    let file = File::open(path)?;

    let mut sha1 = Sha1::new();
    let (apk, pkginfo) = inspect_for_index(file.take(package.size.saturating_add(1)), |bytes| {
        sha1.update(bytes);
    })
    .context("reading signed APK v2 package")?;
    ensure!(apk.size == package.size, "signed APK size mismatch");
    ensure!(apk.sha256 == package.sha256, "signed APK digest mismatch");
    apk.verify(key).context("verifying APK control signature")?;

    let info = Info::parse(std::str::from_utf8(&pkginfo).context("APK .PKGINFO is not UTF-8")?)?;
    info.check_identity(filename, arch)?;
    info.write_record(record, arch, package.size, sha1.finalize().into())
}

// Order in bs_mkapkrepo, excluding fields handled separately.
const OPTIONAL_FIELDS: [(&str, char); 9] = [
    ("size", 'I'),
    ("pkgdesc", 'T'),
    ("url", 'U'),
    ("license", 'L'),
    ("origin", 'o'),
    ("maintainer", 'm'),
    ("builddate", 't'),
    ("commit", 'c'),
    ("provider_priority", 'k'),
];

struct Info<'a> {
    name: &'a str,
    version: &'a str,
    arch: &'a str,
    optional: [Option<&'a str>; OPTIONAL_FIELDS.len()],
    depends: String,
    provides: String,
    install_if: String,
}

impl<'a> Info<'a> {
    fn parse(text: &'a str) -> Result<Self> {
        let mut name = None;
        let mut version = None;
        let mut arch = None;
        let mut optional = [None; OPTIONAL_FIELDS.len()];
        let mut depends = String::new();
        let mut provides = String::new();
        let mut install_if = String::new();
        let mut datahash = None;
        let mut packager = None;
        let mut replaces_priority = None;
        for (i, line) in text.split_terminator('\n').enumerate() {
            ensure!(i < MAX_CONTROL_LINES, "too many APK .PKGINFO lines");
            ensure!(
                line.len() <= MAX_FIELD_BYTES,
                "APK .PKGINFO line exceeds size limit"
            );
            ensure!(
                !line.chars().any(char::is_control),
                "control character in APK .PKGINFO"
            );
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once(" = ")
                .context("malformed APK .PKGINFO line")?;
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid APK .PKGINFO field name"
            );
            let field = match key {
                "pkgname" => &mut name,
                "pkgver" => &mut version,
                "arch" => &mut arch,
                "datahash" => &mut datahash,
                "packager" => &mut packager,
                "replaces_priority" => &mut replaces_priority,
                "depend" | "provides" | "install_if" => {
                    ensure!(
                        !value.trim_matches(' ').is_empty(),
                        "empty APK .PKGINFO {key}"
                    );
                    match key {
                        "depend" => append_list(&mut depends, key, value)?,
                        "provides" => append_list(&mut provides, key, value)?,
                        _ => {
                            for term in value.split_ascii_whitespace() {
                                append_list(&mut install_if, key, term)?;
                            }
                        }
                    }
                    continue;
                }
                _ => {
                    let Some(index) = OPTIONAL_FIELDS.iter().position(|&(name, _)| name == key)
                    else {
                        continue;
                    };
                    if matches!(key, "size" | "builddate" | "provider_priority") {
                        ensure!(
                            value.bytes().all(|b| b.is_ascii_digit())
                                && value.parse::<u64>().is_ok(),
                            "invalid APK .PKGINFO {key}"
                        );
                    }
                    &mut optional[index]
                }
            };
            ensure!(
                field.replace(value).is_none(),
                "duplicate APK .PKGINFO {key}"
            );
        }
        let name = name.context("missing APK .PKGINFO pkgname")?;
        let version = version.context("missing APK .PKGINFO pkgver")?;
        let arch = arch.context("missing APK .PKGINFO arch")?;
        ensure!(
            name.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && name.bytes().all(package_component_byte),
            "unsafe APK pkgname"
        );
        // Artifact selection derives the package name by stripping exactly two
        // hyphen-separated fields. A malformed version must not hide -dbg.
        ensure!(
            version
                .rsplit_once("-r")
                .is_some_and(|(upstream, revision)| {
                    upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
                        && upstream.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~')
                        })
                        && !revision.is_empty()
                        && revision.bytes().all(|b| b.is_ascii_digit())
                }),
            "APK pkgver must have a safe upstream version and numeric -r revision"
        );
        ensure!(
            arch.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "unsafe APK architecture"
        );
        Ok(Self {
            name,
            version,
            arch,
            optional,
            depends,
            provides,
            install_if,
        })
    }

    fn check_identity(&self, filename: &str, directory: &str) -> Result<()> {
        ensure!(
            filename
                .strip_suffix(".apk")
                .and_then(|stem| stem.strip_prefix(self.name))
                .and_then(|tail| tail.strip_prefix('-'))
                == Some(self.version),
            "APK filename does not match .PKGINFO pkgname and pkgver"
        );
        ensure!(
            self.arch == "noarch" || self.arch == directory,
            "APK architecture {} does not match directory {directory}",
            self.arch
        );
        Ok(())
    }

    fn write_record(
        &self,
        output: &mut String,
        directory: &str,
        size: u64,
        control_sha1: [u8; 20],
    ) -> Result<()> {
        // APK v2 Q1 hashes the exact compressed control member. This checksum
        // is solely for client compatibility, not for signature verification.
        output.push_str("C:Q1");
        STANDARD.encode_string(control_sha1, output);
        // OBS invokes bs_mkapkrepo with --rewrite-arch for the target directory.
        write!(
            output,
            "\nP:{}\nV:{}\nA:{directory}\nS:{size}\n",
            self.name, self.version
        )?;
        for ((_, tag), value) in OPTIONAL_FIELDS.into_iter().zip(self.optional) {
            if let Some(value) = value {
                writeln!(output, "{tag}:{value}")?;
            }
        }
        for (tag, list) in [
            ('D', &self.depends),
            ('p', &self.provides),
            ('i', &self.install_if),
        ] {
            if !list.is_empty() {
                writeln!(output, "{tag}:{list}")?;
            }
        }
        output.push('\n');
        Ok(())
    }
}

fn append_list(list: &mut String, key: &str, value: &str) -> Result<()> {
    let separator = usize::from(!list.is_empty());
    ensure!(
        list.len() + separator + value.len() <= MAX_FIELD_BYTES,
        "APK .PKGINFO {key} list exceeds size limit"
    );
    if separator != 0 {
        list.push(' ');
    }
    list.push_str(value);
    Ok(())
}

fn package_component_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
}

fn write_index(mut output: impl io::Write, text: &str) -> Result<()> {
    let mut header = Header::new_ustar();
    header.set_path(INDEX_MEMBER)?;
    header.set_entry_type(EntryType::Regular);
    header.set_size(text.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();

    let mut gzip = GzBuilder::new()
        .mtime(0)
        .write(&mut output, Compression::default());
    gzip.write_all(header.as_bytes())?;
    gzip.write_all(text.as_bytes())?;
    let padding = text.len().next_multiple_of(BLOCK) - text.len();
    gzip.write_all(&[0; BLOCK][..padding])?;
    // OBS omits end records for this member. apk-tools accepts EOF at the
    // next tar header boundary, after reading the gzip trailer.
    gzip.finish()?;
    output.flush()?;
    Ok(())
}

/// Reads a published index, structurally skipping its bounded signature member.
///
/// The reader does not authenticate the signature; the signer checks it before
/// the index can enter the published tree.
///
/// # Errors
///
/// Fails on malformed or oversized gzip members, malformed tar content, invalid
/// UTF-8 index text, or I/O errors.
pub(crate) fn read_signed_index(mut index: impl BufRead) -> Result<String> {
    skip_index_signature(&mut index).context("reading APKINDEX signature member")?;
    read_index(index)
}

/// Reads the index text from a stream positioned at the body gzip boundary.
///
/// # Errors
///
/// Fails if the body is malformed, oversized, or followed by trailing bytes, or
/// if the input cannot be read.
pub(crate) fn read_index(index: impl BufRead) -> Result<String> {
    let compressed = index.take(MAX_COMPRESSED_INDEX_BYTES);
    let mut archive = BufReader::new(GzDecoder::new(compressed));
    let mut block = [0; BLOCK];
    ensure!(
        read_block(&mut archive, &mut block)?,
        "missing APKINDEX tar member"
    );
    let (mut name, mut size) = index_header(&block)?;
    if name == b"DESCRIPTION" {
        ensure!(
            size <= MAX_DESCRIPTION_BYTES,
            "APKINDEX DESCRIPTION exceeds size limit"
        );
        ensure!(
            io::copy(&mut archive.by_ref().take(size), &mut io::sink())? == size,
            "truncated APKINDEX DESCRIPTION"
        );
        read_padding(&mut archive, size)?;
        ensure!(
            read_block(&mut archive, &mut block)?,
            "missing APKINDEX tar member"
        );
        (name, size) = index_header(&block)?;
    }
    ensure!(
        name == INDEX_MEMBER.as_bytes(),
        "unexpected APKINDEX tar member"
    );
    ensure!(
        size <= MAX_INDEX_BYTES as u64,
        "APKINDEX exceeds size limit"
    );
    let mut text = String::new();
    archive
        .by_ref()
        .take(size)
        .read_to_string(&mut text)
        .context("reading APKINDEX tar member as UTF-8")?;
    ensure!(text.len() as u64 == size, "truncated APKINDEX tar member");
    read_padding(&mut archive, size)?;

    let mut tail = 0;
    while read_block(&mut archive, &mut block)? {
        tail += 1;
        ensure!(
            tail <= MAX_TAR_TAIL_BLOCKS && block == [0; BLOCK],
            "unexpected data after APKINDEX tar member"
        );
    }
    ensure!(tail != 1, "incomplete APKINDEX tar end marker");
    let compressed = archive.into_inner().into_inner();
    ensure!(
        compressed.limit() != 0,
        "compressed APKINDEX exceeds size limit"
    );
    ensure!(
        compressed.into_inner().fill_buf()?.is_empty(),
        "trailing bytes after APKINDEX body gzip member"
    );
    Ok(text)
}

fn read_block(input: &mut impl BufRead, block: &mut [u8; BLOCK]) -> Result<bool> {
    if input.fill_buf()?.is_empty() {
        return Ok(false);
    }
    input.read_exact(block)?;
    Ok(true)
}

fn index_header(block: &[u8; BLOCK]) -> Result<(&[u8], u64)> {
    let header = Header::from_byte_slice(block);
    ensure!(
        &block[257..262] == b"ustar" && header.entry_type().is_file(),
        "invalid APKINDEX tar header type"
    );
    let checksum = block[..148]
        .iter()
        .chain(&block[156..])
        .map(|&b| u32::from(b))
        .sum::<u32>()
        + 8 * 32;
    ensure!(
        checksum == header.cksum()?,
        "APKINDEX tar header checksum mismatch"
    );
    ensure!(
        block[345..500].iter().all(|&b| b == 0),
        "unexpected APKINDEX tar path prefix"
    );
    let name_end = block[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name = &block[..name_end];
    let raw_size = std::str::from_utf8(&block[124..136])?.trim_end_matches([' ', '\0']);
    ensure!(
        raw_size.bytes().all(|b| matches!(b, b'0'..=b'7')),
        "invalid APKINDEX tar member size"
    );
    let size = u64::from_str_radix(raw_size, 8).context("invalid APKINDEX tar member size")?;
    Ok((name, size))
}

fn read_padding(input: &mut impl Read, size: u64) -> Result<()> {
    let padding = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
    let mut bytes = [0; BLOCK];
    input.read_exact(&mut bytes[..padding])?;
    ensure!(bytes == [0; BLOCK], "nonzero APKINDEX tar padding");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDENTITY: &str = "pkgname = a-tool\npkgver = 1.2_git20240101-r3\narch = noarch\n";

    #[test]
    fn record_matches_obs_field_order_and_dependency_lists() -> Result<()> {
        let control = format!(
            "{IDENTITY}\
             provides = cmd:a-tool=1.2\n\
             depend = libc\n\
             commit = abcdef\n\
             install_if =   toolkit=1.2  helper \n\
             size = 500\n\
             pkgdesc = Sample tool\n\
             origin = tools\n\
             builddate = 1234567890\n\
             replaces = old-tool\n\
             url = https://example.invalid/tool\n\
             provides = so:libtool.so.1\n\
             provider_priority = 10\n\
             maintainer = Builder <b@example.invalid>\n\
             license = MIT\n\
             install_if = lang \n\
             depend = so:libc.musl-x86.so.1\n"
        );
        let info = Info::parse(&control)?;
        info.check_identity("a-tool-1.2_git20240101-r3.apk", "x86")?;
        let mut text = String::new();
        info.write_record(&mut text, "x86", 412, [0; 20])?;
        assert_eq!(
            text,
            "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             P:a-tool\nV:1.2_git20240101-r3\nA:x86\nS:412\nI:500\n\
             T:Sample tool\nU:https://example.invalid/tool\nL:MIT\n\
             o:tools\nm:Builder <b@example.invalid>\nt:1234567890\nc:abcdef\nk:10\n\
             D:libc so:libc.musl-x86.so.1\np:cmd:a-tool=1.2 so:libtool.so.1\n\
             i:toolkit=1.2 helper lang\n\n"
        );
        Ok(())
    }

    #[test]
    fn refuses_ambiguous_or_malformed_package_metadata() -> Result<()> {
        for extra in [
            "pkgname = duplicate\n",
            "pkgdesc = A\npkgdesc = B\n",
            "packager = A\npackager = B\n",
            "builddate = +17\n",
            "size = 18446744073709551616\n",
            "provides = \n",
            "pkgdesc = no\0print\n",
            "pkgdesc = line with CR\r\n",
            "depend=wrong-separator\n",
        ] {
            assert!(
                Info::parse(&format!("{IDENTITY}{extra}")).is_err(),
                "{extra:?}"
            );
        }
        let too_long = "a".repeat(MAX_FIELD_BYTES);
        assert!(Info::parse(&format!("{IDENTITY}pkgdesc = {too_long}\n")).is_err());
        let half = "a".repeat(MAX_FIELD_BYTES / 2);
        assert!(Info::parse(&format!("{IDENTITY}depend = {half}\ndepend = {half}\n")).is_err());
        assert!(Info::parse(&IDENTITY.replace("a-tool", "../tool")).is_err());
        for version in ["1 /2", "1.2-r3-other-r4", "1.2", "1.2-r", "1.2-rx"] {
            let control = IDENTITY
                .replace("a-tool", "private-dbg")
                .replace("1.2_git20240101-r3", version);
            assert!(Info::parse(&control).is_err(), "{version:?}");
        }

        let control = IDENTITY.replace("noarch", "x86");
        let info = Info::parse(&control)?;
        assert!(
            info.check_identity("a-tool-1.2_git20240101-r3.apk", "x86_64")
                .is_err()
        );
        assert!(
            info.check_identity("other-1.2_git20240101-r3.apk", "x86")
                .is_err()
        );
        assert!(
            info.check_identity("a-tool-1.2_git20240101.apk", "x86")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn body_is_deterministic_and_requires_exact_gzip_boundary() -> Result<()> {
        let mut body = Vec::new();
        let mut empty = Vec::new();
        write_index(&mut body, "P:a-tool\n\n")?;
        write_index(&mut empty, "")?;
        let mut duplicate = Vec::new();
        write_index(&mut duplicate, "P:a-tool\n\n")?;
        assert_eq!(body, duplicate);
        // One header and one data block, with no OBS tar end records.
        assert_eq!(
            io::copy(&mut GzDecoder::new(body.as_slice()), &mut io::sink())?,
            (2 * BLOCK) as u64
        );
        assert_eq!(read_index(body.as_slice())?, "P:a-tool\n\n");
        assert_eq!(read_index(empty.as_slice())?, "");
        assert!(read_index(&body[..body.len() - 1]).is_err());
        body.extend_from_slice(&empty);
        assert!(read_index(body.as_slice()).is_err());
        Ok(())
    }
}
