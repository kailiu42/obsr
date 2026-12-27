//! Native opkg metadata, read without unpacking or decompressing data.tar.*.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use md5::Md5;
use sha2::{Digest, Sha256, digest::Output};

const AR_MAGIC: &[u8] = b"!<arch>\n";
const TAR_BLOCK: u64 = 512;
const MAX_PACKAGE: u64 = 16 * 1024 * 1024 * 1024;
const MAX_CONTROL_GZIP: u64 = 32 * 1024 * 1024;
const MAX_CONTROL_TAR: u64 = 16 * 1024 * 1024;
const MAX_CONTROL: u64 = 1024 * 1024;
const MAX_MEMBERS: usize = 4096;
const MAX_PAX: u64 = 16 * 1024;

#[derive(Debug)]
pub(super) struct Package {
    pub(super) name: String,
    pub(super) arch: String,
    pub(super) version: String,
    fields: crate::debian::Fields,
}

pub(super) fn read(file: &Path) -> Result<Package> {
    read_package(file).with_context(|| format!("reading IPK {}", file.display()))
}

fn read_package(path: &Path) -> Result<Package> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_PACKAGE,
        "invalid IPK file or size"
    );
    let mut input = BufReader::new(file);
    let magic = input.fill_buf()?;
    let mut parts = Parts::default();
    // opkg-build emits ar by default; -c emits a gzip-compressed outer tar.
    if magic.starts_with(AR_MAGIC) {
        input.consume(AR_MAGIC.len());
        read_ar(&mut input, meta.len(), &mut parts)?;
    } else {
        ensure!(magic.starts_with(b"\x1f\x8b"), "invalid IPK archive magic");
        read_gzip_tar(input, MAX_PACKAGE, |name, directory, size, entry| {
            if directory && name == b"." {
                return Ok(());
            }
            ensure!(!directory, "unexpected directory in IPK envelope");
            parts.member(name, size, entry)
        })?;
    }
    ensure!(parts.marker && parts.data, "missing IPK marker or payload");
    parts.control.context("missing IPK control archive")
}

#[derive(Default)]
struct Parts {
    marker: bool,
    control: Option<Package>,
    data: bool,
}

impl Parts {
    fn member(&mut self, name: &[u8], size: u64, entry: &mut dyn Read) -> Result<()> {
        match name {
            b"debian-binary" => {
                ensure!(!self.marker, "duplicate IPK format marker");
                ensure!(size == 4, "invalid IPK format marker size");
                let mut version = [0; 4];
                entry.read_exact(&mut version)?;
                ensure!(&version == b"2.0\n", "unsupported IPK format version");
                self.marker = true;
            }
            b"control.tar.gz" => {
                ensure!(self.control.is_none(), "duplicate IPK control archive");
                ensure!(
                    (1..=MAX_CONTROL_GZIP).contains(&size),
                    "invalid IPK control archive size"
                );
                let mut control = None;
                read_gzip_tar(
                    BufReader::new(entry.take(size)),
                    MAX_CONTROL_TAR,
                    |name, directory, size, entry| {
                        ensure!(
                            !name.starts_with(b"control/"),
                            "member beneath IPK control file"
                        );
                        if name == b"control" {
                            ensure!(
                                !directory && size <= MAX_CONTROL,
                                "invalid IPK control file"
                            );
                            let mut bytes = vec![0; size as usize];
                            entry.read_exact(&mut bytes)?;
                            control = Some(parse_control(&bytes)?);
                        }
                        Ok(())
                    },
                )?;
                self.control = Some(control.context("missing IPK control file")?);
            }
            b"data.tar" | b"data.tar.gz" | b"data.tar.bz2" | b"data.tar.xz" | b"data.tar.lzma"
            | b"data.tar.lz4" | b"data.tar.zst" => {
                ensure!(!self.data && size > 0, "duplicate or empty IPK payload");
                self.data = true;
            }
            _ => bail!("unexpected IPK member {:?}", String::from_utf8_lossy(name)),
        }
        Ok(())
    }
}

fn read_ar(input: &mut (impl BufRead + Seek), len: u64, parts: &mut Parts) -> Result<()> {
    let mut offset = AR_MAGIC.len() as u64;
    for _ in 0..3 {
        let mut header = [0; 60];
        input.read_exact(&mut header)?;
        ensure!(&header[58..] == b"`\n", "invalid IPK ar header");
        let name = str::from_utf8(&header[..16])?
            .trim_end_matches(' ')
            .as_bytes();
        let name = name.strip_suffix(b"/").unwrap_or(name);
        let size = str::from_utf8(&header[48..58])?.trim_matches(' ');
        ensure!(
            !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()),
            "invalid IPK ar member size"
        );
        let size: u64 = size.parse()?;
        let end = offset + header.len() as u64 + size;
        offset = end + size % 2;
        ensure!(offset <= len, "truncated IPK ar member");
        let mut member = input.by_ref().take(size);
        parts.member(name, size, &mut member)?;
        // Only the ar payload needs skipping; it may be gigabytes long.
        if name.starts_with(b"data.tar") {
            input.seek(SeekFrom::Start(end))?;
        } else {
            ensure!(member.limit() == 0, "truncated IPK ar member");
        }
        if !size.is_multiple_of(2) {
            let mut pad = [0];
            input.read_exact(&mut pad)?;
            ensure!(pad == *b"\n", "invalid IPK ar member padding");
        }
    }
    ensure!(offset == len, "unexpected trailing IPK ar data");
    Ok(())
}

fn read_gzip_tar<R: BufRead>(
    input: R,
    max: u64,
    mut visit: impl FnMut(&[u8], bool, u64, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut archive = tar::Archive::new(GzDecoder::new(input).take(max + 1));
    let mut paths = BTreeSet::new();
    let mut end = 0;
    let mut pax_pending = false;
    // Raw entries make size/count limits apply to extension headers, too.
    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        ensure!(index < MAX_MEMBERS, "too many IPK tar members");
        let mut entry = entry?;
        let size = entry.size();
        ensure!(size <= max, "IPK tar member exceeds limit");
        end = entry.raw_file_position() + size.next_multiple_of(TAR_BLOCK);
        ensure!(end <= max, "IPK tar exceeds limit");

        let header = entry.header();
        ensure!(
            &header.as_bytes()[257..263] != b"ustar\0" || header.as_ustar().is_some(),
            "invalid ustar version in IPK"
        );
        let kind = header.entry_type();
        if kind.is_pax_local_extensions() {
            ensure!(
                !pax_pending && (1..=MAX_PAX).contains(&size),
                "invalid IPK PAX header"
            );
            // GNU tar's POSIX mode emits timestamp metadata. Disallow extensions
            // that might make another reader see different names or sizes.
            validate_pax(&mut entry, size)?;
            pax_pending = true;
            continue;
        }
        pax_pending = false;
        let path = entry.path_bytes();
        let directory = kind.is_dir() || (kind.is_file() && path.ends_with(b"/"));
        ensure!(
            (directory && size == 0) || (!directory && kind.is_file()),
            "unsupported IPK tar member type or size"
        );
        let name = checked_path(&path, directory)?;
        ensure!(paths.insert(name.to_vec()), "duplicate IPK tar path");
        // Release the immutable borrow of entry before reading its content.
        let name = paths.get(name).context("missing IPK tar path")?;
        visit(name, directory, size, &mut entry)?;
    }
    ensure!(!pax_pending, "dangling IPK PAX header");

    let mut input = archive.into_inner();
    // The iterator stops after the first zero block (or at EOF). Require both
    // terminator blocks; drain only zero padding and verify the gzip trailer.
    ensure!(
        max + 1 - input.limit() == end + TAR_BLOCK,
        "missing IPK tar terminator"
    );
    let mut block = [0; TAR_BLOCK as usize];
    input.read_exact(&mut block)?;
    ensure!(block.iter().all(|&b| b == 0), "invalid IPK tar terminator");
    let mut buf = [0; 8192];
    loop {
        let count = input.read(&mut buf)?;
        if count == 0 {
            break;
        }
        ensure!(
            input.limit() != 0 && buf[..count].iter().all(|&b| b == 0),
            "invalid IPK tar padding or size"
        );
    }
    ensure!(
        input.limit() != 0 && (max + 1 - input.limit()).is_multiple_of(TAR_BLOCK),
        "invalid IPK tar length"
    );
    ensure!(
        input.into_inner().into_inner().fill_buf()?.is_empty(),
        "trailing IPK gzip data"
    );
    Ok(())
}

fn validate_pax(entry: &mut impl Read, size: u64) -> Result<()> {
    let mut bytes = vec![0; size as usize];
    entry.read_exact(&mut bytes)?;
    let text = str::from_utf8(&bytes)?;
    for line in text
        .strip_suffix('\n')
        .context("unterminated IPK PAX data")?
        .split('\n')
    {
        let (count, attribute) = line.split_once(' ').context("invalid IPK PAX record")?;
        let (key, value) = attribute
            .split_once('=')
            .context("invalid IPK PAX record")?;
        ensure!(
            !count.is_empty()
                && count.bytes().all(|b| b.is_ascii_digit())
                && count.parse::<usize>()? == line.len() + 1
                && !value.chars().any(char::is_control),
            "invalid IPK PAX record"
        );
        ensure!(
            matches!(
                key,
                "atime" | "ctime" | "mtime" | "uid" | "gid" | "uname" | "gname"
            ),
            "unsupported IPK PAX attribute"
        );
    }
    Ok(())
}

fn checked_path(mut name: &[u8], directory: bool) -> Result<&[u8]> {
    ensure!(
        !name.is_empty() && !name.starts_with(b"/"),
        "invalid IPK member path"
    );
    while let Some(rest) = name.strip_prefix(b"./") {
        name = rest;
    }
    if directory {
        if name.is_empty() || name == b"." {
            return Ok(b".");
        }
        name = name.strip_suffix(b"/").unwrap_or(name);
    }
    ensure!(
        name.split(|&b| b == b'/').all(|component| {
            !matches!(component, b"" | b"." | b"..")
                && component
                    .iter()
                    .all(|&b| b.is_ascii_graphic() && b != b'\\')
        }),
        "invalid IPK member path"
    );
    Ok(name)
}

fn parse_control(bytes: &[u8]) -> Result<Package> {
    let mut fields = crate::debian::parse(bytes).context("parsing IPK control paragraph")?;
    let name = fields.remove("Package").context("missing IPK Package")?;
    let arch = fields
        .remove("Architecture")
        .context("missing IPK Architecture")?;
    let version = fields.remove("Version").context("missing IPK Version")?;
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".+-".contains(&b)),
        "invalid IPK Package"
    );
    ensure!(
        !arch.is_empty()
            && arch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)),
        "invalid IPK Architecture"
    );
    let (epoch, upstream, _) = version_parts(&version);
    // opkg returns an epoch difference as a signed int. A larger epoch
    // cannot be ordered reliably by the clients consuming this feed.
    ensure!(
        !upstream.is_empty()
            && version
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"/\\".contains(&b))
            && !version.starts_with(':')
            && epoch.parse::<i32>().is_ok(),
        "invalid IPK Version"
    );
    // Transport and installed-state fields are properties of the feed and
    // client, not inputs from the package's control paragraph.
    fields.retain(|key, _| {
        ![
            "Filename",
            "Size",
            "MD5Sum",
            "SHA256sum",
            "Status",
            "Installed-Time",
            "Auto-Installed",
        ]
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
    });
    Ok(Package {
        name,
        arch,
        version,
        fields,
    })
}

/// opkg compares epoch, upstream, then the suffix after the last hyphen.
pub(super) fn compare(a: &str, b: &str) -> Ordering {
    let (ae, av, ar) = version_parts(a);
    let (be, bv, br) = version_parts(b);
    cmp_decimal(ae.as_bytes(), be.as_bytes())
        .then_with(|| cmp_component(av.as_bytes(), bv.as_bytes()))
        .then_with(|| cmp_component(ar.as_bytes(), br.as_bytes()))
}

fn version_parts(version: &str) -> (&str, &str, &str) {
    let version = version.trim_ascii();
    let (epoch, value) = version
        .split_once(':')
        .filter(|(epoch, _)| epoch.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(("0", version));
    let (upstream, revision) = value.rsplit_once('-').unwrap_or((value, ""));
    (epoch, upstream, revision)
}

fn cmp_decimal(a: &[u8], b: &[u8]) -> Ordering {
    fn significant(digits: &[u8]) -> &[u8] {
        let start = digits
            .iter()
            .position(|&b| b != b'0')
            .unwrap_or(digits.len());
        &digits[start..]
    }
    let a = significant(a);
    let b = significant(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cmp_component(mut a: &[u8], mut b: &[u8]) -> Ordering {
    // Non-digit positions collate as tilde, boundary, letters, punctuation.
    // Digit runs compare by magnitude, not lexical order or integer width.
    fn rank(byte: Option<&u8>) -> i16 {
        match byte.copied() {
            Some(b'~') => -1,
            None | Some(b'0'..=b'9') => 0,
            Some(c) if c.is_ascii_alphabetic() => i16::from(c),
            Some(c) => 256 + i16::from(c),
        }
    }

    while !a.is_empty() || !b.is_empty() {
        let left = rank(a.first());
        let right = rank(b.first());
        match left.cmp(&right) {
            Ordering::Equal if left == 0 => {
                let (x, rest_a) = a.split_at(
                    a.iter()
                        .position(|c| !c.is_ascii_digit())
                        .unwrap_or(a.len()),
                );
                let (y, rest_b) = b.split_at(
                    b.iter()
                        .position(|c| !c.is_ascii_digit())
                        .unwrap_or(b.len()),
                );
                let order = cmp_decimal(x, y);
                if order != Ordering::Equal {
                    return order;
                }
                (a, b) = (rest_a, rest_b);
            }
            Ordering::Equal => (a, b) = (&a[1..], &b[1..]),
            order => return order,
        }
    }
    Ordering::Equal
}

/// Index files already linked into the staging directory under validated basenames.
pub(super) fn write<'a>(
    dir: &Path,
    packages: impl IntoIterator<Item = (&'a str, &'a Package)>,
) -> Result<()> {
    let mut packages: Vec<_> = packages.into_iter().collect();
    let mut filenames = BTreeSet::new();
    for &(filename, _) in &packages {
        ensure!(
            filenames.insert(filename),
            "duplicate IPK filename: {filename}"
        );
    }
    let identity = |a: &Package, b: &Package| {
        (&a.name, &a.arch)
            .cmp(&(&b.name, &b.arch))
            .then_with(|| compare(&a.version, &b.version))
    };
    packages.sort_unstable_by(|(_, a), (_, b)| identity(a, b));
    for pair in packages.windows(2) {
        ensure!(
            identity(pair[0].1, pair[1].1) != Ordering::Equal,
            "duplicate IPK identity: {} and {}",
            pair[0].0,
            pair[1].0
        );
    }
    let path = dir.join("Packages");
    let mut out = BufWriter::new(File::create_new(&path)?);
    for (filename, package) in packages {
        let mut file = File::open(dir.join(filename))?;
        let (size, md5, sha256) = checksums(&mut file)?;
        writeln!(
            out,
            "Package: {}\nVersion: {}\nArchitecture: {}",
            package.name, package.version, package.arch
        )?;
        for (key, value) in &package.fields {
            writeln!(out, "{key}: {value}")?;
        }
        let mut md5_hex = [0; 32];
        let mut sha256_hex = [0; 64];
        hex::encode_to_slice(md5, &mut md5_hex)?;
        hex::encode_to_slice(sha256, &mut sha256_hex)?;
        writeln!(
            out,
            "Filename: {filename}\nSize: {size}\nMD5Sum: {}\nSHA256sum: {}\n",
            str::from_utf8(&md5_hex)?,
            str::from_utf8(&sha256_hex)?
        )?;
    }
    out.flush()?;

    let mut gzip = GzEncoder::new(
        File::create_new(dir.join("Packages.gz"))?,
        Compression::default(),
    );
    io::copy(&mut File::open(path)?, &mut gzip)?;
    gzip.finish()?;
    Ok(())
}

fn checksums(file: &mut File) -> io::Result<(u64, Output<Md5>, Output<Sha256>)> {
    let mut md5 = Md5::new();
    let mut sha256 = Sha256::new();
    let mut size = 0;
    let mut buf = [0; 32 * 1024];
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            return Ok((size, md5.finalize(), sha256.finalize()));
        }
        md5.update(&buf[..count]);
        sha256.update(&buf[..count]);
        size += count as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const CONTROL: &str = "Package: sample\nVersion: 2:1.0-r1\nArchitecture: cortexa72-cortexa53\n\
        Description: Sample package\n Extended description\n .\n Final line\n\
        Depends: libc6 (>= 2.38), zlib\nRecommends: example\nProvides: virtual-example\n\
        Conflicts: old-example\nReplaces: old-example\nLicense: MIT\n\
        OE: sample-recipe\nX-Image-Role: tools\nFilename: ../../bad.ipk\nSize: 1\n\
        md5sum: not-the-md5\nSHA256sum: not-the-sha256\n";

    fn append_files(tar: &mut tar::Builder<impl Write>, entries: &[(&str, &[u8])]) -> Result<()> {
        for &(name, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, bytes)?;
        }
        Ok(())
    }

    fn gzip_tar(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let gzip = GzEncoder::new(Vec::new(), Compression::fast());
        let mut tar = tar::Builder::new(gzip);
        append_files(&mut tar, entries)?;
        Ok(tar.into_inner()?.finish()?)
    }

    fn ar(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let mut archive = AR_MAGIC.to_vec();
        for &(name, bytes) in entries {
            let name = format!("{name}/");
            writeln!(
                archive,
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
                0,
                0,
                0,
                "100644",
                bytes.len(),
            )?;
            archive.extend_from_slice(bytes);
            if !bytes.len().is_multiple_of(2) {
                archive.push(b'\n');
            }
        }
        Ok(archive)
    }

    fn ipk(control: &[(&str, &[u8])], wrap_ar: bool) -> Result<Vec<u8>> {
        let control = gzip_tar(control)?;
        let files: [(&str, &[u8]); 1] = [("usr/bin/sample", b"a build artifact")];
        let (data_name, data) = if wrap_ar {
            let mut tar = tar::Builder::new(Vec::new());
            append_files(&mut tar, &files)?;
            (
                "data.tar.zst",
                ruzstd::encoding::compress_to_vec(
                    tar.into_inner()?.as_slice(),
                    ruzstd::encoding::CompressionLevel::Uncompressed,
                ),
            )
        } else {
            ("data.tar.gz", gzip_tar(&files)?)
        };
        let entries: [(&str, &[u8]); 3] = [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control),
            (data_name, &data),
        ];
        if wrap_ar {
            ar(&entries)
        } else {
            gzip_tar(&entries)
        }
    }

    #[test]
    fn reads_native_archives_and_regenerates_transport_fields() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for wrap_ar in [false, true] {
            let dir = temp.path().join(if wrap_ar { "ar" } else { "tar" });
            fs::create_dir(&dir)?;
            let filename = "chosen.ipk";
            let bytes = ipk(&[("./control", CONTROL.as_bytes())], wrap_ar)?;
            fs::write(dir.join(filename), &bytes)?;
            let package = read(&dir.join(filename))?;
            assert_eq!(package.name, "sample");
            assert_eq!(package.arch, "cortexa72-cortexa53");
            assert_eq!(package.version, "2:1.0-r1");
            write(&dir, [(filename, &package)])?;

            let text = fs::read_to_string(dir.join("Packages"))?;
            let fields = crate::debian::parse(text.as_bytes())?;
            for (key, value) in [
                ("Filename", filename),
                (
                    "Description",
                    "Sample package\n Extended description\n .\n Final line",
                ),
                ("Depends", "libc6 (>= 2.38), zlib"),
                ("Recommends", "example"),
                ("Provides", "virtual-example"),
                ("Conflicts", "old-example"),
                ("Replaces", "old-example"),
                ("License", "MIT"),
                ("OE", "sample-recipe"),
                ("X-Image-Role", "tools"),
            ] {
                assert_eq!(crate::debian::field(&fields, key)?, value);
            }
            assert_eq!(
                crate::debian::field(&fields, "Size")?,
                bytes.len().to_string()
            );
            assert_eq!(
                crate::debian::field(&fields, "MD5Sum")?,
                hex::encode(Md5::digest(&bytes))
            );
            assert_eq!(
                crate::debian::field(&fields, "SHA256sum")?,
                hex::encode(Sha256::digest(&bytes))
            );
            let mut decoded = String::new();
            GzDecoder::new(BufReader::new(File::open(dir.join("Packages.gz"))?))
                .read_to_string(&mut decoded)?;
            assert_eq!(text, decoded);
        }
        Ok(())
    }

    #[test]
    fn rejects_duplicate_control_oversize_and_trailing_gzip_data() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("invalid.ipk");
        let duplicate_field = format!("{CONTROL}package: different\n");
        let oversized = vec![b'a'; MAX_CONTROL as usize + 1];
        for (members, message) in [
            (
                vec![
                    ("control", CONTROL.as_bytes()),
                    ("./control", CONTROL.as_bytes()),
                ],
                "duplicate IPK tar path",
            ),
            (
                vec![("control", duplicate_field.as_bytes())],
                "invalid or repeated Debian field",
            ),
            (
                vec![("control", oversized.as_slice())],
                "invalid IPK control file",
            ),
        ] {
            fs::write(&path, ipk(&members, false)?)?;
            let error = read(&path).expect_err("must reject malformed control");
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
        let mut bytes = ipk(&[("control", CONTROL.as_bytes())], false)?;
        bytes.extend_from_slice(b"junk");
        fs::write(&path, bytes)?;
        let error = read(&path).expect_err("must reject trailing bytes");
        assert!(format!("{error:#}").contains("trailing IPK gzip data"));
        Ok(())
    }

    #[test]
    fn posix_tar_metadata_may_not_override_control_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("posix.ipk");
        let data = gzip_tar(&[("usr/bin/sample", b"a build artifact")])?;
        for (key, value) in [
            ("mtime", b"1.123".as_slice()),
            ("path", b"not-control".as_slice()),
        ] {
            let mut control = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
            control.append_pax_extensions([(key, value)])?;
            append_files(&mut control, &[("control", CONTROL.as_bytes())])?;
            let control = control.into_inner()?.finish()?;
            let bytes = ar(&[
                ("debian-binary", b"2.0\n"),
                ("control.tar.gz", &control),
                ("data.tar.gz", &data),
            ])?;
            fs::write(&path, bytes)?;
            if key == "mtime" {
                assert_eq!(read(&path)?.name, "sample");
            } else {
                let error = read(&path).expect_err("PAX may not redirect the control path");
                assert!(format!("{error:#}").contains("unsupported IPK PAX attribute"));
            }
        }
        Ok(())
    }

    #[test]
    fn stable_index_and_opkg_equivalent_identity_collision() -> Result<()> {
        let first = tempfile::tempdir()?;
        let second = tempfile::tempdir()?;
        let a = ipk(&[("control", CONTROL.as_bytes())], false)?;
        let b_control = CONTROL.replace("Package: sample", "Package: another");
        let b = ipk(&[("control", b_control.as_bytes())], true)?;
        for dir in [first.path(), second.path()] {
            fs::write(dir.join("a.ipk"), &a)?;
            fs::write(dir.join("b.ipk"), &b)?;
        }
        let a = read(&first.path().join("a.ipk"))?;
        let b = read(&first.path().join("b.ipk"))?;
        let eq_control = CONTROL.replace("2:1.0-r1", "02:1.00-r01");
        let eq = ipk(&[("control", eq_control.as_bytes())], true)?;
        fs::write(first.path().join("equivalent.ipk"), eq)?;
        let eq = read(&first.path().join("equivalent.ipk"))?;
        let error = write(first.path(), [("a.ipk", &a), ("equivalent.ipk", &eq)])
            .expect_err("opkg-equivalent records must not coexist");
        assert!(error.to_string().contains("duplicate IPK identity"));

        write(first.path(), [("a.ipk", &a), ("b.ipk", &b)])?;
        write(second.path(), [("b.ipk", &b), ("a.ipk", &a)])?;
        for name in ["Packages", "Packages.gz"] {
            assert_eq!(
                fs::read(first.path().join(name))?,
                fs::read(second.path().join(name))?
            );
        }
        Ok(())
    }

    #[test]
    fn opkg_version_order() {
        for (less, greater) in [
            ("99-r99", "1:1-r0"),
            ("1.0~rc1-r9", "1.0-r0"),
            ("1.0-r1~dev", "1.0-r1"),
            ("1.0-r9", "1.0-r10"),
            ("1.0-a-2", "1.0-a-10"),
            ("1.0-z", "1.0-a-x"),
            ("1.0-Z", "1.0-a"),
            ("1.0a", "1.0+"),
            ("1.0", "1.0+"),
            ("1.0~", "1.0"),
            ("2:9", "10:1"),
            ("1.99999999999999999999", "1.100000000000000000000"),
            ("1-9", "1-10"),
        ] {
            assert_eq!(compare(less, greater), Ordering::Less, "{less}, {greater}");
            assert_eq!(
                compare(greater, less),
                Ordering::Greater,
                "{greater}, {less}"
            );
        }
        for (a, b) in [
            ("1.00", "0:1.0-0"),
            ("0002:1-r01", "2:1-r1"),
            ("1-a0", "1-a"),
        ] {
            assert_eq!(compare(a, b), Ordering::Equal, "{a}, {b}");
        }
    }
}
