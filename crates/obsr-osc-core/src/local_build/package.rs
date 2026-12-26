//! Inspect dependency package headers without extracting files.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::bufread::{GzDecoder, MultiGzDecoder};
use lzma_rust2::XzReader;
use md5::{Digest as _, Md5};
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use tar::{EntryType, Header};

use super::recipe::Kind;

const MAX_DEB_COMPRESSED: u64 = 32 * 1024 * 1024;
const MAX_DEB_TAR: u64 = 16 * 1024 * 1024;
const MAX_DEB_MEMBERS: usize = 4096;
const MAX_ARCH_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_ARCH_MEMBERS: usize = 1_000_000;
const MAX_APK_CONTROL: u64 = 512 * 1024;
const MAX_APK_RECORD: u64 = 128 * 1024;
const MAX_APK_PAYLOAD: u64 = 8 * 1024 * 1024 * 1024;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_EXTENSION_BYTES: u64 = 64 * 1024;
const MAX_XZ_MEMORY_KIB: u32 = 128 * 1024;
const MAX_ZSTD_WINDOW: u64 = 128 * 1024 * 1024;
const TAR_BLOCK: u64 = 512;

/// Binary identity and OBS's format-specific header checksum.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Metadata {
    pub(crate) name: String,
    pub(crate) epoch: Option<String>,
    pub(crate) version: String,
    pub(crate) release: Option<String>,
    pub(crate) arch: String,
    pub(crate) hdrmd5: [u8; 16],
}

impl Metadata {
    /// Check a versioned filename without allocating a second filename.
    pub(crate) fn matches_filename(&self, kind: Kind, filename: &str) -> bool {
        suffix(kind, filename).is_some_and(|suffix| {
            self.filename_parts(kind, suffix)
                .into_iter()
                .try_fold(filename, |rest, part| rest.strip_prefix(part))
                == Some("")
        })
    }

    /// Construct a versioned filename while preserving its full compression suffix.
    pub(crate) fn filename(&self, kind: Kind, suffix: &str) -> String {
        self.filename_parts(kind, suffix).concat()
    }

    fn filename_parts<'a>(&'a self, kind: Kind, suffix: &'a str) -> [&'a str; 10] {
        let (name_sep, arch_sep, epoch) = match kind {
            Kind::Debian => ("_", "_", None),
            Kind::Arch => ("-", "-", self.epoch.as_deref()),
            Kind::Alpine => ("-", "", None),
            Kind::Rpm => ("-", ".", None),
        };
        [
            &self.name,
            name_sep,
            epoch.unwrap_or_default(),
            epoch.map_or("", |_| ":"),
            &self.version,
            self.release.as_ref().map_or("", |_| "-"),
            self.release.as_deref().unwrap_or_default(),
            arch_sep,
            if kind == Kind::Alpine { "" } else { &self.arch },
            suffix,
        ]
    }
}

/// Return the complete binary suffix for this package format.
pub(crate) fn suffix(kind: Kind, filename: &str) -> Option<&'static str> {
    let suffixes: &[&str] = match kind {
        Kind::Debian => &[".deb"],
        Kind::Arch => &[".pkg.tar.gz", ".pkg.tar.xz", ".pkg.tar.zst"],
        Kind::Alpine => &[".apk"],
        Kind::Rpm => &[".rpm"],
    };
    suffixes
        .iter()
        .copied()
        .find(|suffix| filename.ends_with(*suffix))
}

/// Read an archive package's identity and header MD5 from a regular file.
///
/// # Errors
///
/// Returns an I/O error for missing or unreadable files and for malformed,
/// unsupported or oversized packages. RPM uses the existing RPM verifier.
pub(crate) fn inspect(path: &Path, kind: Kind) -> io::Result<Metadata> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid("package is not a regular file"));
    }
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    match kind {
        Kind::Debian => read_deb(file, size),
        Kind::Alpine => {
            let mut input = BufReader::new(file.take(size));
            let metadata = read_apk(&mut input)?;
            if input.get_ref().limit() != 0 {
                return Err(invalid("truncated APK package"));
            }
            Ok(metadata)
        }
        Kind::Arch => {
            let codec = match path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| suffix(kind, name))
            {
                Some(".pkg.tar.gz") => Codec::Gzip,
                Some(".pkg.tar.xz") => Codec::Xz,
                Some(".pkg.tar.zst") => Codec::Zstd,
                _ => return Err(invalid("unsupported Arch package suffix")),
            };
            if size > MAX_ARCH_BYTES {
                return Err(invalid("compressed Arch package exceeds byte limit"));
            }
            let mut input = BufReader::new(file.take(size));
            let info = read_archive(&mut input, codec, TarFormat::Arch)?;
            if input.get_ref().limit() != 0 {
                return Err(invalid("truncated Arch package"));
            }
            parse_arch(&info, Md5::digest(&info).into())
        }
        Kind::Rpm => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "RPM has a separate verifier",
        )),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_source(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, source)
}

fn read_apk(input: &mut impl BufRead) -> io::Result<Metadata> {
    if input.fill_buf()?.starts_with(b"ADB") {
        return Err(invalid("APK v3 is unsupported"));
    }
    let info = match read_apk_segment(&mut *input, true)? {
        Some(info) => info,
        None => read_apk_segment(&mut *input, false)?
            .ok_or_else(|| invalid("missing APK control segment"))?,
    };
    let metadata = parse_pkginfo(Kind::Alpine, &info, Md5::digest(&info).into())?;
    // Check the sole data member's gzip framing, including the footer, without
    // extracting or allocating space for the payload.
    let size = io::copy(
        &mut GzDecoder::new(&mut *input).take(MAX_APK_PAYLOAD + 1),
        &mut io::sink(),
    )?;
    if size == 0 || size > MAX_APK_PAYLOAD || !input.fill_buf()?.is_empty() {
        return Err(invalid(
            "empty or oversized APK data segment or trailing data",
        ));
    }
    Ok(metadata)
}

/// APK v2's signature and control members are tar segments cut at a record
/// boundary, without the end-of-archive blocks of a standalone tar.
fn read_apk_segment(input: impl BufRead, allow_signature: bool) -> io::Result<Option<Vec<u8>>> {
    let mut input = GzDecoder::new(input).take(MAX_APK_CONTROL + 1);
    let mut header = Header::new_old();
    let mut extensions = TarExtensions::default();
    let mut seen = 0u8;
    let mut info = None;
    let mut signed = false;
    for _ in 0..64 {
        let bytes = header.as_mut_bytes();
        if input.read(&mut bytes[..1])? == 0 {
            if extensions.pending() {
                return Err(invalid("orphaned APK tar extension"));
            }
            return if signed {
                Ok(None)
            } else {
                info.map(Some)
                    .ok_or_else(|| invalid("missing .PKGINFO in APK control segment"))
            };
        }
        input.read_exact(&mut bytes[1..])?;
        let size = tar_size(&header)?;
        if size > input.limit() || size.next_multiple_of(TAR_BLOCK) >= input.limit() {
            return Err(invalid("APK control segment exceeds byte limit"));
        }
        let kind = header.entry_type();
        if signed {
            return Err(invalid("extra APK signature record"));
        }
        if kind == EntryType::XHeader {
            extensions.read(kind, read_member(&mut input, size, MAX_EXTENSION_BYTES)?)?;
            read_padding(&mut input, size)?;
            continue;
        }
        if !kind.is_file() || extensions.link || extensions.size.is_some() || size > MAX_APK_RECORD
        {
            return Err(invalid("invalid APK control record"));
        }
        let path = extensions.path.take();
        extensions.local = false;
        let raw_path = path.map_or_else(|| header.path_bytes(), Cow::Owned);
        let name = tar_name(&raw_path, false)?;
        if name.starts_with(b".SIGN.") {
            signed = allow_signature
                && seen == 0
                && (1..=8192).contains(&size)
                && [
                    b".SIGN.RSA.".as_slice(),
                    b".SIGN.RSA256.",
                    b".SIGN.RSA512.",
                    b".SIGN.DSA.",
                ]
                .iter()
                .any(|prefix| {
                    name.strip_prefix(*prefix)
                        .is_some_and(|key| !key.is_empty())
                })
                && !name.contains(&b'/');
            if !signed {
                return Err(invalid("invalid APK signature record"));
            }
        } else {
            let flag = 1
                << match name {
                    b".PKGINFO" => 0,
                    b".pre-install" => 1,
                    b".post-install" => 2,
                    b".pre-upgrade" => 3,
                    b".post-upgrade" => 4,
                    b".pre-deinstall" => 5,
                    b".post-deinstall" => 6,
                    b".trigger" => 7,
                    _ => return Err(invalid("unknown APK control record")),
                };
            if seen & flag != 0 {
                return Err(invalid("duplicate APK control record"));
            }
            seen |= flag;
        }
        if name == b".PKGINFO" {
            info = Some(read_member(&mut input, size, MAX_APK_RECORD)?);
        } else {
            skip(&mut input, size)?;
        }
        read_padding(&mut input, size)?;
    }
    Err(invalid("APK control segment exceeds member limit"))
}

fn read_deb(mut input: impl Read + Seek, size: u64) -> io::Result<Metadata> {
    const MAGIC: &[u8; 8] = b"!<arch>\n";
    const HEADER: usize = 60;
    let mut magic = [0; MAGIC.len()];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid("invalid Debian ar magic"));
    }

    let mut offset = MAGIC.len() as u64;
    let mut control = None;
    let mut have_data = false;
    for index in 0..MAX_DEB_MEMBERS {
        if offset == size {
            break;
        }
        let mut header = [0; HEADER];
        input.read_exact(&mut header)?;
        let (name, length) = ar_member(&header)?;
        let end = offset + HEADER as u64 + length;
        let next = end + length % 2;
        if next > size {
            return Err(invalid("truncated Debian ar member"));
        }

        if index == 0 {
            if name != "debian-binary" {
                return Err(invalid("expected debian-binary first in Debian archive"));
            }
            if check_deb_version(&mut input, length)? != length {
                input.seek(SeekFrom::Start(end))?;
            }
        } else if name.starts_with('_') {
            // Debian reserves underscore-prefixed members for optional extensions.
            input.seek(SeekFrom::Start(end))?;
        } else if control.is_none() {
            let codec = match name {
                "control.tar" => Codec::Plain,
                "control.tar.gz" => Codec::Gzip,
                "control.tar.xz" => Codec::Xz,
                "control.tar.zst" => Codec::Zstd,
                _ => return Err(invalid("expected supported Debian control archive")),
            };
            if length > MAX_DEB_COMPRESSED {
                return Err(invalid(
                    "compressed Debian control archive exceeds byte limit",
                ));
            }
            let mut member = BufReader::new(HashReader {
                input: input.by_ref().take(length),
                digest: Md5::new(),
            });
            let info = read_archive(&mut member, codec, TarFormat::Debian)?;
            let HashReader { input, digest } = member.into_inner();
            if input.limit() != 0 {
                return Err(invalid("truncated Debian control archive"));
            }
            control = Some(parse_deb(&info, digest.finalize().into())?);
        } else {
            let is_data = matches!(
                name,
                "data.tar"
                    | "data.tar.gz"
                    | "data.tar.xz"
                    | "data.tar.zst"
                    | "data.tar.bz2"
                    | "data.tar.lzma"
            );
            if have_data {
                if is_data || name == "debian-binary" || name.starts_with("control.tar") {
                    return Err(invalid("duplicate Debian ar member"));
                }
            } else if is_data && length > 0 {
                have_data = true;
            } else {
                return Err(invalid(
                    "expected Debian data archive after control archive",
                ));
            }
            // The package payload isn't part of the backend's header checksum.
            input.seek(SeekFrom::Start(end))?;
        }

        if length % 2 != 0 {
            let mut padding = [0];
            input.read_exact(&mut padding)?;
            if padding != *b"\n" {
                return Err(invalid("invalid Debian ar padding"));
            }
        }
        offset = next;
    }
    if offset != size {
        return Err(invalid("Debian ar archive exceeds member limit"));
    }
    if !have_data {
        return Err(invalid("missing Debian data archive"));
    }
    control.ok_or_else(|| invalid("missing Debian control archive"))
}

fn ar_member(header: &[u8; 60]) -> io::Result<(&str, u64)> {
    if &header[58..] != b"`\n" {
        return Err(invalid("invalid Debian ar header trailer"));
    }
    let name = text(&header[..16])?.trim_end_matches(' ');
    let name = name.strip_suffix('/').unwrap_or(name);
    if name.is_empty()
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\'))
    {
        return Err(invalid("invalid Debian ar member name"));
    }
    let length = number(text(&header[48..58])?.trim_matches(' '))?;
    Ok((name, length))
}

fn check_deb_version(input: &mut impl Read, length: u64) -> io::Result<u64> {
    let mut prefix = [0; 64];
    let n = length.min(prefix.len() as u64) as usize;
    input.read_exact(&mut prefix[..n])?;
    let minor = split_byte(&prefix[..n], b'\n')
        .and_then(|(line, _)| line.strip_prefix(b"2."))
        .ok_or_else(|| invalid("invalid debian-binary version"))?;
    if minor.is_empty() || !minor.iter().all(u8::is_ascii_digit) {
        return Err(invalid("invalid debian-binary version"));
    }
    Ok(n as u64)
}

struct HashReader<R> {
    input: R,
    digest: Md5,
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
}

enum Codec {
    Plain,
    Gzip,
    Xz,
    Zstd,
}

#[derive(Clone, Copy)]
enum TarFormat {
    Debian,
    Arch,
}

fn read_archive(input: &mut impl BufRead, codec: Codec, format: TarFormat) -> io::Result<Vec<u8>> {
    let result = match codec {
        Codec::Plain => read_tar(&mut *input, format),
        Codec::Gzip => read_tar(MultiGzDecoder::new(&mut *input), format),
        Codec::Xz => read_tar(
            XzReader::new_mem_limit(&mut *input, true, MAX_XZ_MEMORY_KIB),
            format,
        ),
        Codec::Zstd => read_tar(Zstd::new(&mut *input), format),
    };
    let info = result.map_err(|error| {
        // The codecs also use Other, Unsupported and OutOfMemory for malformed
        // headers or rejected dictionaries. These are corrupt cache entries.
        if matches!(
            error.kind(),
            io::ErrorKind::Other | io::ErrorKind::OutOfMemory | io::ErrorKind::Unsupported
        ) {
            invalid_source(error)
        } else {
            error
        }
    })?;
    if !input.fill_buf()?.is_empty() {
        return Err(invalid("trailing compressed package data"));
    }
    Ok(info)
}

struct Zstd<R> {
    input: R,
    decoder: FrameDecoder,
    frame_bytes: u64,
    has_content_size: bool,
}

impl<R> Zstd<R> {
    fn new(input: R) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_ZSTD_WINDOW);
        Self {
            input,
            decoder,
            frame_bytes: 0,
            has_content_size: false,
        }
    }
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.decoder.can_collect() != 0 {
                let n = self.decoder.read(buf)?;
                self.frame_bytes += n as u64;
                return Ok(n);
            }
            if !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.input, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(invalid_source)?;
                continue;
            }
            if self.has_content_size && self.frame_bytes != self.decoder.content_size() {
                return Err(invalid("incorrect Zstandard frame content size"));
            }
            if let Some(expected) = self.decoder.get_checksum_from_data()
                && self.decoder.get_calculated_checksum() != Some(expected)
            {
                return Err(invalid("incorrect Zstandard frame checksum"));
            }
            if self.input.fill_buf()?.is_empty() {
                return Ok(0);
            }
            let mut prefix = [0; 5];
            self.input.read_exact(&mut prefix)?;
            match self.decoder.reset(prefix.as_slice().chain(&mut self.input)) {
                Ok(()) => {
                    let descriptor = prefix[4];
                    if descriptor & 8 != 0 {
                        return Err(invalid("reserved Zstandard frame descriptor bit"));
                    }
                    // ruzstd reports zero for both an absent size and a declared zero.
                    self.has_content_size = descriptor & 0xe0 != 0;
                    self.frame_bytes = 0;
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => skip(&mut self.input, u64::from(length))?,
                Err(error) => return Err(invalid_source(error)),
            }
        }
    }
}

fn read_tar(reader: impl Read, format: TarFormat) -> io::Result<Vec<u8>> {
    let (wanted, max_bytes, max_members) = match format {
        TarFormat::Debian => (b"control".as_slice(), MAX_DEB_TAR, MAX_DEB_MEMBERS),
        TarFormat::Arch => (b".PKGINFO".as_slice(), MAX_ARCH_BYTES, MAX_ARCH_MEMBERS),
    };
    // A byte past the budget distinguishes EOF from a stream that hit the cap.
    let mut input = reader.take(max_bytes + 1);
    let mut info = None;
    let mut header = Header::new_old();
    let mut extensions = TarExtensions::default();
    let mut members = 0;
    loop {
        input.read_exact(header.as_mut_bytes())?;
        if zero(header.as_bytes()) {
            if extensions.pending() {
                return Err(invalid("orphaned tar extension"));
            }
            input.read_exact(header.as_mut_bytes())?;
            if !zero(header.as_bytes()) {
                return Err(invalid("invalid tar end marker"));
            }
            // Drain the decoder to verify compression footers, even if the
            // desired member was the first file in the archive.
            let mut buffer = [0; 8192];
            loop {
                let n = input.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                if !zero(&buffer[..n]) {
                    return Err(invalid("nonzero data after tar end marker"));
                }
            }
            let total = max_bytes + 1 - input.limit();
            if total > max_bytes || !total.is_multiple_of(TAR_BLOCK) {
                return Err(invalid("invalid or oversized tar padding"));
            }
            return info.ok_or_else(|| invalid("missing package metadata in tar archive"));
        }
        if members == max_members {
            return Err(invalid("tar archive exceeds member limit"));
        }
        members += 1;

        let raw_size = tar_size(&header)?;
        let kind = header.entry_type();
        match kind {
            EntryType::GNULongName
            | EntryType::GNULongLink
            | EntryType::XHeader
            | EntryType::XGlobalHeader => {
                if header.as_ustar().is_none() && header.as_gnu().is_none() {
                    return Err(invalid("invalid tar extension header"));
                }
                let bytes = read_member(&mut input, raw_size, MAX_EXTENSION_BYTES)?;
                extensions.read(kind, bytes)?;
                read_padding(&mut input, raw_size)?;
                continue;
            }
            EntryType::Regular | EntryType::Continuous => {}
            EntryType::Directory
            | EntryType::Link
            | EntryType::Symlink
            | EntryType::Char
            | EntryType::Block
            | EntryType::Fifo
                if extensions.size.unwrap_or(raw_size) == 0 => {}
            _ => return Err(invalid("unsupported tar member type or size")),
        }

        let size = extensions.size.take().unwrap_or(raw_size);
        if size > input.limit().saturating_sub(1) {
            return Err(invalid("tar member exceeds archive byte limit"));
        }
        let path = extensions.path.take();
        if std::mem::take(&mut extensions.link)
            && !matches!(kind, EntryType::Link | EntryType::Symlink)
        {
            return Err(invalid("tar link extension describes a non-link member"));
        }
        extensions.local = false;
        let raw_path = path.map_or_else(|| header.path_bytes(), Cow::Owned);
        let directory = kind.is_dir() || (kind.is_file() && size == 0 && raw_path.ends_with(b"/"));
        let name = tar_name(&raw_path, directory)?;
        if name.split(|&byte| byte == b'/').next() == Some(wanted) {
            if name != wanted || !kind.is_file() || directory || info.is_some() {
                return Err(invalid("invalid or duplicate package metadata member"));
            }
            info = Some(read_member(&mut input, size, MAX_HEADER_BYTES)?);
        } else {
            skip(&mut input, size)?;
        }
        read_padding(&mut input, size)?;
    }
}

fn tar_name(mut path: &[u8], directory: bool) -> io::Result<&[u8]> {
    let original = path;
    while let Some(rest) = path.strip_prefix(b"./") {
        path = rest;
    }
    if directory {
        if path == b"." || (path.is_empty() && !original.is_empty()) {
            return Ok(b"");
        }
        path = path.strip_suffix(b"/").unwrap_or(path);
    }
    if path
        .iter()
        .any(|&byte| byte.is_ascii_control() || byte == b'\\')
        || path
            .split(|&byte| byte == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(invalid("invalid tar member path"));
    }
    Ok(path)
}

fn tar_size(header: &Header) -> io::Result<u64> {
    let bytes = header.as_bytes();
    let fields = bytes[..148].iter().chain(&bytes[156..]);
    let expected = header.cksum().map_err(invalid_source)?;
    let unsigned = fields.clone().map(|&b| u32::from(b)).sum::<u32>() + 8 * 32;
    if unsigned != expected {
        let signed = fields.map(|&b| i32::from(b as i8)).sum::<i32>() + 8 * 32;
        if i64::from(signed) != i64::from(expected) {
            return Err(invalid("incorrect tar header checksum"));
        }
    }
    let size = &header.as_old().size;
    if size[0] & 0x80 != 0 && size[..4] != [0x80, 0, 0, 0] {
        return Err(invalid("tar member size out of range"));
    }
    if &bytes[257..263] == b"ustar\0" && header.as_ustar().is_none() {
        return Err(invalid("invalid ustar header version"));
    }
    header.entry_size().map_err(invalid_source)
}

#[derive(Default)]
struct TarExtensions {
    path: Option<Vec<u8>>,
    size: Option<u64>,
    link: bool,
    local: bool,
}

impl TarExtensions {
    fn pending(&self) -> bool {
        self.path.is_some() || self.link || self.local
    }

    fn read(&mut self, kind: EntryType, mut data: Vec<u8>) -> io::Result<()> {
        if matches!(kind, EntryType::GNULongName | EntryType::GNULongLink) {
            if data.pop() != Some(0) || data.is_empty() || data.contains(&0) {
                return Err(invalid("invalid GNU tar name extension"));
            }
            if kind == EntryType::GNULongName {
                if self.path.replace(data).is_some() {
                    return Err(invalid("duplicate tar path extension"));
                }
            } else if std::mem::replace(&mut self.link, true) {
                return Err(invalid("duplicate tar link extension"));
            }
            return Ok(());
        }

        let local = kind == EntryType::XHeader;
        if (local && self.local) || (!local && self.pending()) {
            return Err(invalid("conflicting PAX headers"));
        }
        self.local = local;
        let mut records = data.as_slice();
        while !records.is_empty() {
            let (prefix, _) =
                split_byte(records, b' ').ok_or_else(|| invalid("missing PAX record length"))?;
            let length = number(text(prefix)?)?;
            if length > records.len() as u64 || length <= (prefix.len() + 2) as u64 {
                return Err(invalid("invalid PAX record length"));
            }
            let length = length as usize;
            let (key, value) = records[prefix.len() + 1..length]
                .strip_suffix(b"\n")
                .and_then(|record| split_byte(record, b'='))
                .ok_or_else(|| invalid("invalid PAX record"))?;
            if key.is_empty() || key.iter().any(u8::is_ascii_control) {
                return Err(invalid("invalid PAX key"));
            }
            match key {
                b"path"
                    if local && self.path.is_none() && !value.is_empty() && !value.contains(&0) =>
                {
                    self.path = Some(value.to_vec());
                }
                b"linkpath" if local && !self.link && !value.is_empty() && !value.contains(&0) => {
                    self.link = true;
                }
                b"size" if local && self.size.is_none() => self.size = Some(number(text(value)?)?),
                b"path" | b"linkpath" | b"size" | b"SCHILY.realsize" | b"SCHILY.filetype"
                | b"SCHILY.holesdata" => return Err(invalid("unsupported PAX layout override")),
                _ if key.starts_with(b"GNU.sparse.") => {
                    return Err(invalid("unsupported PAX sparse member"));
                }
                _ => {}
            }
            records = &records[length..];
        }
        Ok(())
    }
}

fn read_member(input: &mut impl Read, size: u64, limit: u64) -> io::Result<Vec<u8>> {
    if size > limit {
        return Err(invalid("tar metadata member exceeds byte limit"));
    }
    let mut bytes = vec![0; size as usize];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn skip(input: &mut impl Read, count: u64) -> io::Result<()> {
    let read = io::copy(&mut input.take(count), &mut io::sink())?;
    if read != count {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated archive member",
        ));
    }
    Ok(())
}

fn read_padding(input: &mut impl Read, size: u64) -> io::Result<()> {
    let n = ((TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK) as usize;
    let mut bytes = [0; TAR_BLOCK as usize];
    input.read_exact(&mut bytes[..n])?;
    if !zero(&bytes[..n]) {
        return Err(invalid("nonzero tar member padding"));
    }
    Ok(())
}

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

fn split_byte(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let i = bytes.iter().position(|&byte| byte == separator)?;
    Some((&bytes[..i], &bytes[i + 1..]))
}

fn text(bytes: &[u8]) -> io::Result<&str> {
    str::from_utf8(bytes).map_err(invalid_source)
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn number(value: &str) -> io::Result<u64> {
    if !digits(value) {
        return Err(invalid("invalid archive decimal number"));
    }
    value.parse().map_err(invalid_source)
}

#[derive(Default)]
struct Identity<'a> {
    name: Option<&'a str>,
    evr: Option<&'a str>,
    arch: Option<&'a str>,
}

impl<'a> Identity<'a> {
    fn set(&mut self, kind: Kind, key: &str, value: &'a str) -> io::Result<bool> {
        let field = match (kind, key) {
            (Kind::Arch | Kind::Alpine, "pkgname") => &mut self.name,
            (Kind::Arch | Kind::Alpine, "pkgver") => &mut self.evr,
            (Kind::Arch | Kind::Alpine, "arch") => &mut self.arch,
            (Kind::Debian, key) if key.eq_ignore_ascii_case("Package") => &mut self.name,
            (Kind::Debian, key) if key.eq_ignore_ascii_case("Version") => &mut self.evr,
            (Kind::Debian, key) if key.eq_ignore_ascii_case("Architecture") => &mut self.arch,
            _ => return Ok(false),
        };
        if value.is_empty() || field.replace(value).is_some() {
            return Err(invalid("empty or duplicate package identity field"));
        }
        Ok(true)
    }

    fn finish(self, kind: Kind, hdrmd5: [u8; 16]) -> io::Result<Metadata> {
        let name = self.name.ok_or_else(|| invalid("missing package name"))?;
        let evr = self.evr.ok_or_else(|| invalid("missing package version"))?;
        let arch = self
            .arch
            .ok_or_else(|| invalid("missing package architecture"))?;
        let (epoch, version) = match evr.split_once(':') {
            Some((epoch, version)) if digits(epoch) => (Some(epoch), version),
            Some(_) => return Err(invalid("invalid package epoch")),
            None => (None, evr),
        };
        let (version, release) = version
            .rsplit_once('-')
            .map_or((version, None), |(version, release)| {
                (version, Some(release))
            });
        let valid = match kind {
            Kind::Debian => {
                name.len() >= 2
                    && name.as_bytes()[0].is_ascii_alphanumeric()
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b)
                    })
                    && version.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && version.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || b"+.~".contains(&b)
                            || (b == b'-' && release.is_some())
                            || (b == b':' && epoch.is_some())
                    })
                    && release.is_none_or(|release| {
                        !release.is_empty()
                            && release
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"+.~".contains(&b))
                    })
                    && arch.as_bytes()[0].is_ascii_alphanumeric()
                    && arch
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }
            Kind::Arch => {
                !name.starts_with(['-', '.'])
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+_.@-".contains(&b))
                    && !version.is_empty()
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"/\\:-".contains(&b))
                    && release.is_some_and(|release| {
                        release.split_once('.').map_or_else(
                            || digits(release),
                            |(major, minor)| digits(major) && digits(minor),
                        )
                    })
                    && arch.as_bytes()[0].is_ascii_alphabetic()
                    && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }
            Kind::Alpine => {
                name.as_bytes()[0].is_ascii_alphanumeric()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                    && epoch.is_none()
                    && version.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
                    && release.is_some_and(|release| release.strip_prefix('r').is_some_and(digits))
                    && arch.as_bytes()[0].is_ascii_alphabetic()
                    && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }
            Kind::Rpm => false,
        };
        if !valid {
            return Err(invalid(
                "invalid package name, version, release or architecture",
            ));
        }
        Ok(Metadata {
            name: name.to_owned(),
            epoch: epoch.map(str::to_owned),
            version: version.to_owned(),
            release: release.map(str::to_owned),
            arch: arch.to_owned(),
            hdrmd5,
        })
    }
}

fn parse_deb(bytes: &[u8], hdrmd5: [u8; 16]) -> io::Result<Metadata> {
    let mut identity = Identity::default();
    let mut continuation = false;
    let mut ended = false;
    for line in text(bytes)?.lines() {
        if line.is_empty() {
            ended = true;
            continue;
        }
        if ended || line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(invalid("invalid Debian control paragraph"));
        }
        if line.starts_with([' ', '\t']) {
            if !continuation || line.trim_ascii().is_empty() {
                return Err(invalid("invalid Debian control field continuation"));
            }
        } else {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("missing Debian control field delimiter"))?;
            if !key
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(invalid("invalid Debian control field name"));
            }
            continuation = !identity.set(Kind::Debian, key, value.trim_ascii())?;
        }
    }
    identity.finish(Kind::Debian, hdrmd5)
}

fn parse_arch(bytes: &[u8], hdrmd5: [u8; 16]) -> io::Result<Metadata> {
    parse_pkginfo(Kind::Arch, bytes, hdrmd5)
}

fn parse_pkginfo(kind: Kind, bytes: &[u8], hdrmd5: [u8; 16]) -> io::Result<Metadata> {
    let mut identity = Identity::default();
    for line in text(bytes)?.split_terminator('\n') {
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(invalid("invalid control character in .PKGINFO"));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(" = ")
            .ok_or_else(|| invalid("missing .PKGINFO field delimiter"))?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return Err(invalid("invalid .PKGINFO field name"));
        }
        identity.set(kind, key, value)?;
    }
    identity.finish(kind, hdrmd5)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;

    use flate2::{Compression, write::GzEncoder};

    use super::*;

    const APK: &[u8] =
        include_bytes!("../../../obsr-solv/difftest/corpus/busybox-binsh-1.37.0-r24.apk");

    #[test]
    fn alpine_reads_signed_and_unsigned_v2_with_the_backend_header_checksum() {
        let mut unsigned = APK;
        io::copy(&mut GzDecoder::new(&mut unsigned), &mut io::sink()).unwrap();
        for mut input in [APK, unsigned] {
            let metadata = read_apk(&mut input).unwrap();
            assert_eq!(metadata.name, "busybox-binsh");
            assert_eq!(metadata.version, "1.37.0");
            assert_eq!(metadata.release.as_deref(), Some("r24"));
            assert_eq!(metadata.arch, "noarch");
            assert_eq!(
                metadata.hdrmd5,
                [
                    0x68, 0xda, 0x23, 0x15, 0x54, 0x91, 0x25, 0xed, 0x13, 0x16, 0xd0, 0x27, 0xf5,
                    0x5e, 0x81, 0x50,
                ],
            );
            assert!(metadata.matches_filename(Kind::Alpine, "busybox-binsh-1.37.0-r24.apk"));
            assert!(
                !metadata.matches_filename(Kind::Alpine, "busybox-binsh-1.37.0-r24-noarch.apk")
            );
        }
    }

    #[test]
    fn alpine_rejects_truncation_v3_and_malformed_control_segments() {
        assert!(read_apk(&mut b"ADB.test".as_slice()).is_err());
        for cut in [1, 12, APK.len() / 2, APK.len() - 1] {
            assert!(read_apk(&mut &APK[..cut]).is_err());
        }
        let info = b"pkgname = patch\npkgver = 2.8-r0\narch = x86_64\n";
        let oversized = vec![0; (MAX_APK_RECORD + 1) as usize];
        for (entries, detail) in [
            (
                vec![
                    (".PKGINFO", EntryType::Regular, info.as_slice()),
                    (".PKGINFO", EntryType::Regular, info.as_slice()),
                ],
                "duplicate",
            ),
            (
                vec![(".post-install", EntryType::Regular, &b"echo ok"[..])],
                "missing .PKGINFO",
            ),
            (
                vec![(".PKGINFO", EntryType::Regular, oversized.as_slice())],
                "invalid APK control",
            ),
            (
                vec![(".PKGINFO", EntryType::Symlink, &[][..])],
                "invalid APK control",
            ),
        ] {
            let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
            for (name, kind, body) in entries {
                let mut header = Header::new_ustar();
                header.set_path(name).unwrap();
                header.set_entry_type(kind);
                header.set_size(body.len() as u64);
                header.set_cksum();
                gzip.write_all(header.as_bytes()).unwrap();
                gzip.write_all(body).unwrap();
                gzip.write_all(&[0; 512][..body.len().next_multiple_of(512) - body.len()])
                    .unwrap();
            }
            let bytes = gzip.finish().unwrap();
            assert!(
                read_apk(&mut bytes.as_slice())
                    .unwrap_err()
                    .to_string()
                    .contains(detail)
            );
        }
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../obsr-repostore/tests/data")
            .join(name)
    }

    #[test]
    fn debian_header_matches_obs_and_filename_omits_epoch() -> io::Result<()> {
        let metadata = inspect(&fixture("fixture.deb"), Kind::Debian)?;
        assert_eq!(metadata.name, "obsr-fixture-deb");
        assert_eq!(metadata.epoch.as_deref(), Some("1"));
        assert_eq!(metadata.version, "2.0~rc1");
        assert_eq!(metadata.release.as_deref(), Some("3"));
        assert_eq!(metadata.arch, "amd64");
        assert_eq!(
            metadata.hdrmd5,
            [
                0x9f, 0x7c, 0x69, 0xae, 0xb2, 0x2f, 0x5a, 0x1a, 0xff, 0xa8, 0xb7, 0xa9, 0x1c, 0x89,
                0x05, 0x49
            ],
        );
        assert_eq!(
            metadata.filename(Kind::Debian, ".deb"),
            "obsr-fixture-deb_2.0~rc1-3_amd64.deb",
        );
        assert!(!metadata.matches_filename(Kind::Debian, "obsr-fixture-deb_1:2.0~rc1-3_amd64.deb"));
        let native = inspect(&fixture("widget_1_amd64.deb"), Kind::Debian)?;
        assert_eq!(native.release, None);
        assert!(native.matches_filename(Kind::Debian, "widget_1_amd64.deb"));
        Ok(())
    }

    #[test]
    fn arch_header_matches_obs_in_all_supported_compressions() -> io::Result<()> {
        for (file, filename, checksum) in [
            (
                "fixture-1.pkg.tar.gz",
                "obsr-fixture-arch-1.9-1-x86_64.pkg.tar.gz",
                [
                    0x65, 0x06, 0x15, 0xd8, 0x52, 0xd4, 0xb4, 0x3b, 0x39, 0x61, 0x40, 0x74, 0x96,
                    0xf5, 0xa4, 0x44,
                ],
            ),
            (
                "fixture-2.pkg.tar.xz",
                "obsr-fixture-arch-1.10-2-x86_64.pkg.tar.xz",
                [
                    0x34, 0x16, 0x7f, 0xa4, 0x24, 0x7d, 0x6b, 0x7c, 0xac, 0xe6, 0x49, 0xe0, 0x7e,
                    0xf6, 0x09, 0x00,
                ],
            ),
            (
                "fixture-split.pkg.tar.zst",
                "obsr-fixture-split-1.10-2-any.pkg.tar.zst",
                [
                    0x2a, 0xa9, 0xe2, 0x91, 0x13, 0xe8, 0xe7, 0x78, 0xb2, 0x13, 0x28, 0xed, 0x67,
                    0x29, 0x43, 0x1e,
                ],
            ),
        ] {
            let metadata = inspect(&fixture(file), Kind::Arch)?;
            assert_eq!(metadata.hdrmd5, checksum, "{file}");
            assert!(
                metadata.matches_filename(Kind::Arch, filename),
                "{metadata:?}"
            );
            assert!(!metadata.matches_filename(Kind::Arch, file));
        }
        Ok(())
    }

    #[test]
    fn arch_preserves_multidigit_epoch_and_dotted_release() -> io::Result<()> {
        let metadata = parse_arch(
            b"pkgname = split-debug\npkgver = 12:1.2_r123-11.23\narch = any\n",
            [0; 16],
        )?;
        assert_eq!(metadata.epoch.as_deref(), Some("12"));
        assert_eq!(metadata.version, "1.2_r123");
        assert_eq!(metadata.release.as_deref(), Some("11.23"));
        assert_eq!(
            metadata.filename(Kind::Arch, ".pkg.tar.zst"),
            "split-debug-12:1.2_r123-11.23-any.pkg.tar.zst",
        );
        assert!(
            !metadata.matches_filename(Kind::Arch, "split-debug-1.2_r123-11.23-any.pkg.tar.zst")
        );
        Ok(())
    }

    #[test]
    fn corrupt_arch_compression_is_rejected_after_metadata() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        for (file, offset) in [
            ("fixture-1.pkg.tar.gz", 8),
            ("fixture-2.pkg.tar.xz", 3),
            ("fixture-split.pkg.tar.zst", 1),
        ] {
            let mut bytes = fs::read(fixture(file))?;
            let path = dir.path().join(file);
            fs::write(&path, &bytes[..bytes.len() - 1])?;
            assert!(inspect(&path, Kind::Arch).is_err(), "truncated {file}");
            let i = bytes.len() - offset;
            bytes[i] ^= 1;
            fs::write(&path, bytes)?;
            assert!(inspect(&path, Kind::Arch).is_err(), "damaged {file}");
        }
        Ok(())
    }

    #[test]
    fn debian_checks_control_footer_and_skipped_data_extent() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixture.deb");
        let mut bytes = fs::read(fixture("fixture.deb"))?;
        fs::write(&path, &bytes[..bytes.len() - 1])?;
        assert!(
            inspect(&path, Kind::Debian).is_err(),
            "truncated data member"
        );

        // The fixture's 4-byte debian-binary precedes its gzip control member.
        let control = 8 + 60 + 4;
        let header = bytes[control..control + 60]
            .try_into()
            .expect("fixture control ar header");
        let (name, length) = ar_member(header)?;
        assert_eq!(name, "control.tar.gz");
        bytes[control + 60 + length as usize - 8] ^= 1;
        fs::write(&path, bytes)?;
        assert!(inspect(&path, Kind::Debian).is_err(), "bad control CRC");
        Ok(())
    }
}
