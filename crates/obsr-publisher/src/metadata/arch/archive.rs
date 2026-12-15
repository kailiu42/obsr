use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::str;

use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::GzDecoder;
use lzma_rust2::XzReader;
use md5::{Digest, Md5};
use ruzstd::decoding::StreamingDecoder;
use sha2::Sha256;
use tar::{EntryType, Header};

const BLOCK: usize = 512;
const BUFFER: usize = 32 * 1024;
const MAX_PACKAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
// The XZ cap includes decoder overhead as well as the LZMA2 dictionary.
const XZ_MEMORY_KIB: u32 = 128 * 1024;
const ZSTD_WINDOW_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MEMBERS: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 4096;
const MAX_PAX_BYTES: usize = 64 * 1024;
const MAX_INFO_BYTES: usize = 1024 * 1024;
const MAX_FILE_LIST_BYTES: usize = 64 * 1024 * 1024;
const CONTROL: [&str; 5] = [".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"];

/// Archive metadata and digests of the original compressed package.
#[derive(Debug)]
pub(super) struct Package {
    pub info: String,
    pub files: Vec<String>,
    pub md5: String,
    pub sha256: String,
    pub compressed_size: u64,
}

/// Reads an Arch package without extracting or following any archive member.
///
/// # Errors
///
/// Fails on invalid, ambiguous, unsupported, or oversized archives and on I/O errors.
pub(super) fn read(path: &Path) -> Result<Package> {
    let read = || {
        ensure!(
            path.symlink_metadata()?.is_file(),
            "Arch package must be a regular file"
        );
        read_package(
            File::open(path)?,
            path.extension().and_then(|ext| ext.to_str()),
        )
    };
    read().with_context(|| format!("read Arch package {}", path.display()))
}

fn read_package(file: File, extension: Option<&str>) -> Result<Package> {
    let mut input = BufReader::with_capacity(
        BUFFER,
        Hashing {
            inner: Bounded::new(file, "compressed package exceeds byte limit"),
            md5: Md5::new(),
            sha256: Sha256::new(),
        },
    );

    // Package compressors emit one stream. Check the physical EOF as well as
    // decoder EOF so a second stream or garbage cannot hide behind the tar.
    let (info, files) = match extension {
        Some("gz") => scan_tar(GzDecoder::new(&mut input))?,
        Some("xz") => {
            let package = scan_tar(XzReader::new_mem_limit(&mut input, false, XZ_MEMORY_KIB))?;
            // XZ permits groups of four zero bytes after the stream footer.
            check_zero_tail(&mut input, &mut [0; BUFFER], 4)
                .context("invalid XZ stream padding")?;
            package
        }
        Some("zst") => read_zstd(&mut input)?,
        _ => bail!("unsupported Arch package compression"),
    };
    ensure!(input.fill_buf()?.is_empty(), "trailing compressed data");

    let Hashing { inner, md5, sha256 } = input.into_inner();
    Ok(Package {
        info,
        files,
        md5: hex::encode(md5.finalize()),
        sha256: hex::encode(sha256.finalize()),
        compressed_size: inner.bytes,
    })
}

fn read_zstd(input: &mut impl Read) -> Result<(String, Vec<String>)> {
    // ruzstd returns zero for both an absent content size and a declared zero.
    // Read the descriptor as well to distinguish the two cases.
    let mut prefix = [0; 5];
    input
        .read_exact(&mut prefix)
        .context("read Zstandard frame header")?;
    let descriptor = prefix[4];
    ensure!(
        descriptor & 0x08 == 0,
        "reserved Zstandard descriptor bit is set"
    );
    let decoder = StreamingDecoder::new_with_max_window_size(
        prefix.as_slice().chain(input),
        ZSTD_WINDOW_BYTES,
    )
    .context("open Zstandard frame")?;
    let mut decoded = Bounded::new(decoder, "decompressed package exceeds byte limit");
    let package = read_tar(&mut decoded)?;
    let frame = decoded.inner.decoder;
    if descriptor & 0xe0 != 0 {
        ensure!(
            frame.content_size() == decoded.bytes,
            "Zstandard frame content size mismatch"
        );
    }
    // ruzstd exposes the checksum but does not compare it itself.
    if let Some(expected) = frame.get_checksum_from_data() {
        ensure!(
            frame.get_calculated_checksum() == Some(expected),
            "Zstandard frame checksum mismatch"
        );
    }
    Ok(package)
}

struct Hashing<R> {
    inner: R,
    md5: Md5,
    sha256: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.md5.update(&buf[..n]);
        self.sha256.update(&buf[..n]);
        Ok(n)
    }
}

struct Bounded<R> {
    inner: R,
    bytes: u64,
    error: &'static str,
}

impl<R> Bounded<R> {
    fn new(inner: R, error: &'static str) -> Self {
        Self {
            inner,
            bytes: 0,
            error,
        }
    }
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = MAX_PACKAGE_BYTES - self.bytes;
        // Probe even at the limit: a synthetic EOF could hide a codec footer
        // error or accept a longer stream.
        let limit = remaining.max(1).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..limit])?;
        if n as u64 > remaining {
            return Err(io::Error::new(io::ErrorKind::InvalidData, self.error));
        }
        self.bytes += n as u64;
        Ok(n)
    }
}

fn scan_tar(input: impl Read) -> Result<(String, Vec<String>)> {
    read_tar(&mut Bounded::new(
        input,
        "decompressed package exceeds byte limit",
    ))
}

#[derive(Default)]
struct Extensions {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    local: bool,
}

fn read_tar(input: &mut impl Read) -> Result<(String, Vec<String>)> {
    // Iterate headers directly: the regular tar iterator eagerly allocates
    // long-name records and accepts EOF without both tar end blocks.
    let mut header = Header::new_old();
    let mut scratch = [0; BUFFER];
    let mut extensions = Extensions::default();
    let mut member_count = 0;
    let mut list_bytes = 0;
    let mut control_seen = [false; CONTROL.len()];
    let mut info = None;
    let mut files = Vec::new();
    loop {
        input
            .read_exact(header.as_mut_bytes())
            .context("read tar header or end block")?;
        if all_zero(header.as_bytes()) {
            ensure!(
                !extensions.local && extensions.path.is_none() && extensions.link.is_none(),
                "orphaned tar extension"
            );
            input
                .read_exact(header.as_mut_bytes())
                .context("read second tar end block")?;
            ensure!(all_zero(header.as_bytes()), "invalid second tar end block");
            check_zero_tail(input, &mut scratch, BLOCK as u64).context("invalid tar tail")?;
            break;
        }
        member_count += 1;
        ensure!(member_count <= MAX_MEMBERS, "too many tar members");
        check_header(&header)?;
        let header_size = header.entry_size().context("read tar member size")?;
        let kind = header.entry_type();
        if read_extension(input, &header, kind, header_size, &mut extensions)? {
            read_padding(input, header_size, &mut scratch)?;
            continue;
        }

        let Extensions {
            path, link, size, ..
        } = std::mem::take(&mut extensions);
        let size = size.unwrap_or(header_size);
        ensure!(size <= MAX_PACKAGE_BYTES, "tar member exceeds byte limit");
        let has_body = matches!(kind, EntryType::Regular | EntryType::Continuous);
        match kind {
            EntryType::Regular
            | EntryType::Continuous
            | EntryType::Directory
            | EntryType::Link
            | EntryType::Symlink
            | EntryType::Char
            | EntryType::Block
            | EntryType::Fifo => {}
            _ => bail!("unsupported tar member type {kind:?}"),
        }
        ensure!(has_body || size == 0, "non-file tar member has a body");

        let raw_name = path.map_or_else(|| header.path_bytes(), Cow::Owned);
        let directory = kind.is_dir()
            || (header.as_gnu().is_none()
                && header.as_ustar().is_none()
                && header.as_old().linkflag == [0]
                && raw_name.ends_with(b"/"));
        let name = member_path(&raw_name, directory)?;
        check_link(&header, kind, link.as_deref())?;

        let root = name.split('/').next().unwrap_or(name);
        if let Some(index) = CONTROL.iter().position(|&file| file == root) {
            ensure!(
                name == root && kind.is_file() && !directory,
                "invalid tar control member {name:?}"
            );
            ensure!(
                !control_seen[index],
                "duplicate tar control member {name:?}"
            );
            control_seen[index] = true;
            if name == ".PKGINFO" {
                let bytes = read_bounded(input, size, MAX_INFO_BYTES, ".PKGINFO")?;
                info = Some(String::from_utf8(bytes).context(".PKGINFO must be UTF-8")?);
            } else {
                skip_body(input, size, &mut scratch)?;
            }
        } else {
            if !name.is_empty() {
                list_bytes += name.len() + usize::from(directory) + 1;
                ensure!(
                    list_bytes <= MAX_FILE_LIST_BYTES,
                    "tar file list exceeds byte limit"
                );
                files.push(if directory {
                    format!("{name}/")
                } else {
                    name.to_owned()
                });
            }
            skip_body(input, size, &mut scratch)?;
        }
        read_padding(input, size, &mut scratch)?;
    }
    let info = info.context("Arch package is missing .PKGINFO")?;
    files.sort_unstable();
    files.dedup();
    Ok((info, files))
}

fn check_header(header: &Header) -> Result<()> {
    let bytes = header.as_bytes();
    let fields = bytes[..148].iter().chain(&bytes[156..]);
    let unsigned = fields.clone().map(|&b| u32::from(b)).sum::<u32>() + 8 * 32;
    let expected = header.cksum().context("read tar header checksum")?;
    if unsigned != expected {
        // Historic tar writers summed signed characters instead.
        let signed = fields.map(|&b| i32::from(b as i8)).sum::<i32>() + 8 * 32;
        ensure!(
            i64::from(signed) == i64::from(expected),
            "tar header checksum mismatch"
        );
    }
    let size = &header.as_old().size;
    // The base-256 form holds more than u64 in a 12-byte size field.
    // Reject negative and out-of-range values before tar's conversion.
    if size[0] & 0x80 != 0 {
        ensure!(
            size[..4] == [0x80, 0, 0, 0],
            "tar member size is out of range"
        );
    }
    Ok(())
}

fn read_extension(
    input: &mut impl Read,
    header: &Header,
    kind: EntryType,
    size: u64,
    extensions: &mut Extensions,
) -> Result<bool> {
    let limit = match kind {
        EntryType::GNULongName | EntryType::GNULongLink => MAX_PATH_BYTES + 1,
        EntryType::XHeader | EntryType::XGlobalHeader => MAX_PAX_BYTES,
        _ => return Ok(false),
    };
    ensure!(
        header.as_ustar().is_some() || header.as_gnu().is_some(),
        "invalid tar extension header"
    );
    let mut bytes = read_bounded(input, size, limit, "tar extension")?;
    match kind {
        EntryType::GNULongName | EntryType::GNULongLink => {
            ensure!(bytes.pop() == Some(0), "unterminated GNU tar long name");
            let slot = if kind == EntryType::GNULongName {
                &mut extensions.path
            } else {
                &mut extensions.link
            };
            ensure!(slot.is_none(), "conflicting tar name extensions");
            *slot = Some(bytes);
        }
        EntryType::XGlobalHeader => {
            ensure!(
                !extensions.local && extensions.path.is_none() && extensions.link.is_none(),
                "global PAX record between a local extension and its member"
            );
            read_pax(&bytes, None)?;
        }
        EntryType::XHeader => {
            ensure!(
                !extensions.local,
                "multiple local PAX records for one member"
            );
            extensions.local = true;
            read_pax(&bytes, Some(extensions))?;
        }
        _ => unreachable!("non-extension member was returned above"),
    }
    Ok(true)
}

fn read_pax(mut bytes: &[u8], mut extensions: Option<&mut Extensions>) -> Result<()> {
    while !bytes.is_empty() {
        let space = bytes
            .iter()
            .position(|&b| b == b' ')
            .context("missing PAX record length")?;
        let len = usize::try_from(decimal(&bytes[..space]).context("invalid PAX record length")?)?;
        ensure!(
            len > space + 2 && len <= bytes.len(),
            "PAX record length is out of range"
        );
        let record = bytes[space + 1..len]
            .strip_suffix(b"\n")
            .context("unterminated PAX record")?;
        let equals = record
            .iter()
            .position(|&b| b == b'=')
            .context("missing PAX keyword separator")?;
        let key = &record[..equals];
        let value = &record[equals + 1..];
        ensure!(
            !key.is_empty() && !key.iter().any(u8::is_ascii_control),
            "invalid PAX keyword"
        );
        match key {
            b"path" | b"linkpath" => {
                let extensions = extensions
                    .as_deref_mut()
                    .context("global PAX path override")?;
                let slot = if key == b"path" {
                    &mut extensions.path
                } else {
                    &mut extensions.link
                };
                path_text(value)?;
                ensure!(slot.is_none(), "conflicting tar name extensions");
                *slot = Some(value.to_vec());
            }
            b"size" => {
                let extensions = extensions
                    .as_deref_mut()
                    .context("global PAX size override")?;
                ensure!(extensions.size.is_none(), "duplicate PAX size");
                extensions.size = Some(decimal(value).context("invalid PAX size")?);
            }
            b"SCHILY.realsize" | b"SCHILY.filetype" | b"SUN.holesdata" => {
                bail!("unsupported PAX member layout");
            }
            _ if key.starts_with(b"GNU.sparse.") => bail!("unsupported PAX sparse member"),
            _ => {} // Timestamps, owners and extended attributes do not change tar framing.
        }
        bytes = &bytes[len..];
    }
    Ok(())
}

fn decimal(bytes: &[u8]) -> Result<u64> {
    ensure!(
        !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit),
        "expected decimal digits"
    );
    Ok(str::from_utf8(bytes)?.parse()?)
}

fn path_text(raw: &[u8]) -> Result<&str> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_PATH_BYTES,
        "tar path length is out of range"
    );
    let path = str::from_utf8(raw).context("tar path must be UTF-8")?;
    ensure!(
        !path.chars().any(char::is_control) && !path.contains('\\'),
        "invalid tar path {path:?}"
    );
    Ok(path)
}

fn member_path(raw: &[u8], directory: bool) -> Result<&str> {
    let mut path = path_text(raw)?;
    if directory && matches!(path, "." | "./") {
        return Ok("");
    }
    path = path.strip_prefix("./").unwrap_or(path);
    if directory {
        path = path.strip_suffix('/').unwrap_or(path);
    }
    let bytes = path.as_bytes();
    let drive = bytes.get(1) == Some(&b':') && bytes[0].is_ascii_alphabetic();
    ensure!(
        !drive && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "unsafe tar member path {path:?}"
    );
    Ok(path)
}

fn check_link(header: &Header, kind: EntryType, target: Option<&[u8]>) -> Result<()> {
    if !matches!(kind, EntryType::Link | EntryType::Symlink) {
        ensure!(
            target.is_none(),
            "tar link extension describes a non-link member"
        );
        return Ok(());
    }
    let raw = header.link_name_bytes();
    let target = target
        .or(raw.as_deref())
        .context("missing tar link target")?;
    if kind == EntryType::Link {
        member_path(target, false)?;
    } else {
        // Symlinks may point outside the package (e.g. systemd masks to /dev/null).
        // Only their member names enter the index; links are never resolved.
        path_text(target)?;
    }
    Ok(())
}

fn read_bounded(input: &mut impl Read, size: u64, limit: usize, field: &str) -> Result<Vec<u8>> {
    ensure!(size <= limit as u64, "{field} exceeds byte limit");
    let mut data = vec![0; size as usize];
    input
        .read_exact(&mut data)
        .with_context(|| format!("read {field} body"))?;
    Ok(data)
}

fn skip_body(input: &mut impl Read, mut size: u64, scratch: &mut [u8]) -> Result<()> {
    while size != 0 {
        let n = size.min(scratch.len() as u64) as usize;
        input
            .read_exact(&mut scratch[..n])
            .context("read tar member body")?;
        size -= n as u64;
    }
    Ok(())
}

fn read_padding(input: &mut impl Read, size: u64, scratch: &mut [u8]) -> Result<()> {
    let padding = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
    let padding = &mut scratch[..padding];
    input
        .read_exact(padding)
        .context("read tar member padding")?;
    ensure!(all_zero(padding), "nonzero tar member padding");
    Ok(())
}

fn check_zero_tail(input: &mut impl Read, scratch: &mut [u8], alignment: u64) -> Result<()> {
    let mut size = 0;
    loop {
        let n = match input.read(scratch) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        ensure!(all_zero(&scratch[..n]), "nonzero trailing data");
        size += n as u64;
    }
    ensure!(size.is_multiple_of(alignment), "incomplete padding block");
    Ok(())
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use flate2::{Compression, write::GzEncoder};
    use lzma_rust2::{XzOptions, XzWriter};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    const INFO: &str = "# package info\npkgname = example\n";
    const CODECS: [&str; 3] = ["gz", "xz", "zst"];

    fn header(name: &[u8], kind: EntryType, size: u64) -> Header {
        let mut header = Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_entry_type(kind);
        header.set_size(size);
        header
    }

    fn append(output: &mut Vec<u8>, mut header: Header, body: &[u8]) {
        header.set_cksum();
        output.extend_from_slice(header.as_bytes());
        output.extend_from_slice(body);
        output.resize(output.len().next_multiple_of(BLOCK), 0);
    }

    fn member(output: &mut Vec<u8>, name: &[u8], kind: EntryType, body: &[u8]) {
        append(output, header(name, kind, body.len() as u64), body);
    }

    fn tar_with_info() -> Vec<u8> {
        let mut output = Vec::new();
        member(
            &mut output,
            b".PKGINFO",
            EntryType::Regular,
            INFO.as_bytes(),
        );
        output
    }

    fn end(output: &mut Vec<u8>) {
        output.extend_from_slice(&[0; 2 * BLOCK]);
    }

    fn compress(tar: &[u8], ext: &str) -> Result<Vec<u8>> {
        match ext {
            "gz" => {
                let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
                writer.write_all(tar)?;
                Ok(writer.finish()?)
            }
            "xz" => {
                let mut writer = XzWriter::new(Vec::new(), XzOptions::with_preset(0))?;
                writer.write_all(tar)?;
                Ok(writer.finish()?)
            }
            "zst" => Ok(compress_to_vec(tar, CompressionLevel::Fastest)),
            _ => bail!("unknown fixture codec {ext}"),
        }
    }

    fn read_fixture(ext: &str, compressed: &[u8]) -> Result<Package> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(format!("example.pkg.tar.{ext}"));
        fs::write(&path, compressed)?;
        read(&path)
    }

    fn pax(key: &str, value: &str) -> String {
        let body = format!(" {key}={value}\n");
        let mut length = body.len() + 1;
        loop {
            let next = body.len() + length.to_string().len();
            if next == length {
                return format!("{length}{body}");
            }
            length = next;
        }
    }

    #[test]
    fn lists_sorted_payload_and_hashes_original_bytes_in_all_codecs() -> Result<()> {
        let gnu_name = format!("usr/share/{}", "x".repeat(120));
        let pax_name = format!("usr/share/{}", "a".repeat(140));
        let mut tar = tar_with_info();
        member(&mut tar, b".BUILDINFO", EntryType::Regular, b"control");
        member(&mut tar, b".MTREE", EntryType::Regular, b"control");
        member(&mut tar, b".INSTALL", EntryType::Regular, b"control");
        member(&mut tar, b".CHANGELOG", EntryType::Regular, b"control");
        member(&mut tar, b"./", EntryType::Directory, b"");
        member(&mut tar, b"usr/share", EntryType::Directory, b"");
        member(&mut tar, b"./usr/", EntryType::Directory, b"");
        member(
            &mut tar,
            b".payload",
            EntryType::Regular,
            b"not a control file",
        );
        member(
            &mut tar,
            b"././@LongLink",
            EntryType::GNULongName,
            format!("{gnu_name}\0").as_bytes(),
        );
        member(
            &mut tar,
            b"././@LongLink",
            EntryType::GNULongLink,
            format!("{pax_name}\0").as_bytes(),
        );
        member(&mut tar, b"link", EntryType::Link, b"");
        member(
            &mut tar,
            b"global",
            EntryType::XGlobalHeader,
            pax("mtime", "1580000000.1").as_bytes(),
        );
        let extensions = pax("path", &pax_name) + &pax("size", "4");
        member(
            &mut tar,
            b"extended",
            EntryType::XHeader,
            extensions.as_bytes(),
        );
        append(&mut tar, header(b"short", EntryType::Regular, 0), b"body");
        let mut symlink = header(b"usr/masked", EntryType::Symlink, 0);
        symlink.set_link_name("/dev/null")?;
        append(&mut tar, symlink, b"");
        end(&mut tar);
        tar.extend_from_slice(&[0; BLOCK]);

        for ext in CODECS {
            let mut compressed = compress(&tar, ext)?;
            if ext == "xz" {
                compressed.extend_from_slice(&[0; 4]);
            }
            let package = read_fixture(ext, &compressed)?;
            assert_eq!(package.info, INFO);
            assert_eq!(
                package.files,
                [
                    ".payload",
                    "usr/",
                    "usr/masked",
                    "usr/share/",
                    &pax_name,
                    &gnu_name
                ],
            );
            assert_eq!(package.md5, hex::encode(Md5::digest(&compressed)));
            assert_eq!(package.sha256, hex::encode(Sha256::digest(&compressed)));
            assert_eq!(package.compressed_size, compressed.len() as u64);
        }
        Ok(())
    }

    #[test]
    fn rejects_truncated_corrupt_and_trailing_compressed_data() -> Result<()> {
        let mut tar = tar_with_info();
        end(&mut tar);
        for ext in CODECS {
            let mut compressed = compress(&tar, ext)?;
            let len = compressed.len();
            let checksum_offset = match ext {
                "gz" => 8,  // CRC32 first in the trailer
                "xz" => 12, // stream footer CRC32
                _ => 4,     // Zstandard frame content checksum
            };
            assert!(
                read_fixture(ext, &compressed[..len - 1]).is_err(),
                "{ext}: truncated"
            );
            compressed[len - checksum_offset] ^= 1;
            assert!(
                read_fixture(ext, &compressed).is_err(),
                "{ext}: incorrect checksum"
            );
            compressed[len - checksum_offset] ^= 1;
            compressed.push(0);
            assert!(
                read_fixture(ext, &compressed).is_err(),
                "{ext}: invalid compressed suffix"
            );
        }
        Ok(())
    }

    #[test]
    fn checks_zstd_frame_size_and_bounds_window_before_decoding() -> Result<()> {
        let mut tar = tar_with_info();
        end(&mut tar);
        let mut compressed = compress(&tar, "zst")?;
        let mut oversized = compressed.clone();
        oversized[5] = 18 << 3; // window log 28: 256 MiB
        let error = read_fixture("zst", &oversized).expect_err("oversized Zstandard window");
        assert!(format!("{error:#}").contains("window"), "{error:#}");

        // Turn an omitted content size into an explicit four-byte zero.
        compressed[4] |= 0x80;
        drop(compressed.splice(6..6, 0u32.to_le_bytes()));
        let error = read_fixture("zst", &compressed).expect_err("wrong Zstandard frame size");
        assert!(
            format!("{error:#}").contains("content size mismatch"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_incomplete_or_ambiguous_tar_framing() {
        let mut single_end = tar_with_info();
        single_end.extend_from_slice(&[0; BLOCK]);
        assert!(
            scan_tar(single_end.as_slice()).is_err(),
            "only one end block"
        );

        let mut body = tar_with_info();
        let mut truncated = header(b"file", EntryType::Regular, 4);
        truncated.set_cksum();
        body.extend_from_slice(truncated.as_bytes());
        body.extend_from_slice(b"abc");
        assert!(scan_tar(body.as_slice()).is_err(), "truncated member body");

        let mut corrupt = tar_with_info();
        end(&mut corrupt);
        corrupt[0] ^= 1;
        assert!(
            scan_tar(corrupt.as_slice()).is_err(),
            "invalid tar checksum"
        );

        let mut trailer = tar_with_info();
        end(&mut trailer);
        let tail = trailer.len();
        member(&mut trailer, b"extra", EntryType::Regular, b"hidden");
        assert!(
            scan_tar(trailer.as_slice()).is_err(),
            "member after tar EOF"
        );
        trailer.truncate(tail);
        trailer.push(0);
        assert!(
            scan_tar(trailer.as_slice()).is_err(),
            "partial trailing block"
        );
    }

    #[test]
    fn requires_unique_bounded_regular_utf8_pkginfo() {
        let mut missing = Vec::new();
        end(&mut missing);
        assert!(scan_tar(missing.as_slice()).is_err());
        for (kind, body) in [
            (EntryType::Directory, b"".as_slice()),
            (EntryType::Regular, b"\xFF"),
        ] {
            let mut tar = Vec::new();
            member(&mut tar, b".PKGINFO", kind, body);
            end(&mut tar);
            assert!(scan_tar(tar.as_slice()).is_err(), "{kind:?}, {body:?}");
        }
        let mut oversized = Vec::new();
        append(
            &mut oversized,
            header(b".PKGINFO", EntryType::Regular, MAX_INFO_BYTES as u64 + 1),
            b"",
        );
        let error = scan_tar(oversized.as_slice()).expect_err("oversized .PKGINFO declaration");
        assert!(
            error.to_string().contains(".PKGINFO exceeds byte limit"),
            "{error:#}"
        );

        let mut tar = tar_with_info();
        member(&mut tar, b"./.PKGINFO", EntryType::Regular, INFO.as_bytes());
        end(&mut tar);
        let error = scan_tar(tar.as_slice()).expect_err("normalized control name is duplicated");
        assert!(
            error.to_string().contains("duplicate tar control member"),
            "{error:#}"
        );

        let mut tar = tar_with_info();
        member(&mut tar, b".BUILDINFO", EntryType::Regular, b"one");
        member(&mut tar, b".BUILDINFO", EntryType::Regular, b"two");
        end(&mut tar);
        assert!(
            scan_tar(tar.as_slice()).is_err(),
            "duplicate ancillary control member"
        );
    }

    #[test]
    fn rejects_unsafe_names_after_resolving_tar_extensions() {
        for name in [
            b"/absolute".as_slice(),
            b"usr/../outside",
            b"usr//empty",
            b"C:/outside",
            b"usr\\outside",
            b"foo\n%INJECTED%",
            b"usr/\xff",
        ] {
            let mut tar = tar_with_info();
            member(&mut tar, name, EntryType::Regular, b"");
            end(&mut tar);
            assert!(scan_tar(tar.as_slice()).is_err(), "{name:?}");
        }

        let mut tar = tar_with_info();
        member(
            &mut tar,
            b"extended",
            EntryType::XHeader,
            pax("path", "../outside").as_bytes(),
        );
        member(&mut tar, b"innocent", EntryType::Regular, b"");
        end(&mut tar);
        assert!(scan_tar(tar.as_slice()).is_err(), "PAX traversal");

        let mut tar = tar_with_info();
        member(
            &mut tar,
            b"././@LongLink",
            EntryType::GNULongName,
            b"/outside\0",
        );
        member(&mut tar, b"innocent", EntryType::Regular, b"");
        end(&mut tar);
        assert!(scan_tar(tar.as_slice()).is_err(), "GNU absolute path");
    }

    #[test]
    fn rejects_malformed_unbounded_or_orphaned_tar_extensions() {
        for (kind, body) in [
            (EntryType::XHeader, b"999 path=short\n".as_slice()),
            (EntryType::XHeader, b"9 path=x\n10 path=y\n"),
            (EntryType::XGlobalHeader, b"9 path=x\n"),
            (EntryType::GNULongName, b"unterminated"),
        ] {
            let mut tar = tar_with_info();
            member(&mut tar, b"extension", kind, body);
            member(&mut tar, b"innocent", EntryType::Regular, b"");
            end(&mut tar);
            assert!(scan_tar(tar.as_slice()).is_err(), "{kind:?}, {body:?}");
        }

        for (kind, limit) in [
            (EntryType::XHeader, MAX_PAX_BYTES),
            (EntryType::GNULongName, MAX_PATH_BYTES + 1),
        ] {
            let mut tar = tar_with_info();
            append(&mut tar, header(b"extension", kind, limit as u64 + 1), b"");
            let error = scan_tar(tar.as_slice()).expect_err("oversized tar extension declaration");
            assert!(
                error
                    .to_string()
                    .contains("tar extension exceeds byte limit"),
                "{error:#}"
            );
        }

        let mut tar = tar_with_info();
        member(
            &mut tar,
            b"././@LongLink",
            EntryType::GNULongName,
            b"filename\0",
        );
        end(&mut tar);
        assert!(
            scan_tar(tar.as_slice()).is_err(),
            "extension before tar EOF"
        );
    }

    #[test]
    fn decoded_byte_budget_does_not_turn_invalid_tail_into_eof() -> Result<()> {
        let mut tar = tar_with_info();
        end(&mut tar);
        let bytes = MAX_PACKAGE_BYTES - tar.len() as u64;
        let mut exact = Bounded {
            inner: tar.as_slice(),
            bytes,
            error: "test limit",
        };
        read_tar(&mut exact)?;

        tar.extend_from_slice(&[0; BLOCK]);
        let mut over = Bounded {
            inner: tar.as_slice(),
            bytes,
            error: "test limit",
        };
        let error = read_tar(&mut over).expect_err("bytes after the byte limit must be rejected");
        assert!(format!("{error:#}").contains("test limit"), "{error:#}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn does_not_open_a_package_symlink() -> Result<()> {
        let mut tar = tar_with_info();
        end(&mut tar);
        let dir = tempfile::tempdir()?;
        let actual = dir.path().join("raw");
        let link = dir.path().join("example.pkg.tar.gz");
        fs::write(&actual, compress(&tar, "gz")?)?;
        std::os::unix::fs::symlink(&actual, &link)?;
        assert!(read(&link).is_err());
        Ok(())
    }
}
