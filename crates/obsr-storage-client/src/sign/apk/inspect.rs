//! Bounded validation of the three gzip members of an Alpine APK v2 package.

use std::collections::HashSet;
use std::io::{self, BufRead, BufReader, Read};

use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use tonic::Status;

use super::ApkPublicKey;

const BLOCK: usize = 512;
const MAX_SIGNATURE: u64 = 64 * 1024;
const MAX_PAX: u64 = 64 * 1024;
const MAX_PKGINFO: u64 = 1024 * 1024;
const MAX_TAR_TAIL: usize = 64 * 1024 / BLOCK;
// apk-tools requires paths and link targets shorter than PATH_MAX - 10.
const MAX_PATH: usize = 4096 - 11;

/// A structurally validated APK v2 package, before authenticating its signature.
#[derive(Debug)]
#[non_exhaustive]
pub struct Apk {
    /// Total compressed package size in bytes.
    pub size: u64,
    /// SHA-256 digest of the original package bytes, including the signature member.
    pub sha256: [u8; 32],
    /// Byte offset of the compressed control member.
    pub control_offset: u64,
    /// SHA-256 digest of the original compressed control member.
    pub control_sha256: [u8; 32],
    /// SHA-256 digest of the original compressed data member, matched against `.PKGINFO`.
    pub data_sha256: [u8; 32],
    signature: Option<Signature>,
}

#[derive(Debug)]
struct Signature {
    name: Vec<u8>,
    bytes: Vec<u8>,
}

impl Apk {
    /// Authenticates the package using the expected RSA256 signing key.
    ///
    /// # Errors
    ///
    /// Returns `FailedPrecondition` without exactly one signature for this key,
    /// or `DataLoss` if that signature does not verify.
    pub fn verify(&self, key: &ApkPublicKey) -> Result<(), Status> {
        let signature = self
            .signature
            .as_ref()
            .filter(|sig| sig.name == key.signature_name().as_bytes())
            .ok_or_else(|| {
                Status::failed_precondition(
                    "APK must have one signature for the expected RSA256 key",
                )
            })?;
        key.verify(&self.control_sha256, &signature.bytes)
    }

    /// Compare the original compressed control and data members, not their decoded content.
    #[must_use]
    pub fn same_payload(&self, other: &Self) -> bool {
        self.control_sha256 == other.control_sha256 && self.data_sha256 == other.data_sha256
    }
}

/// Validates a v2 package without extracting it and hashes its original compressed bytes.
///
/// # Errors
///
/// Format failures are `InvalidData` or `UnexpectedEof`; source I/O errors are unchanged.
pub fn inspect(reader: impl Read) -> io::Result<Apk> {
    inspect_package(reader, |_| {}, |_| {})
}

/// Validates a v2 package for indexing and returns the original `.PKGINFO` bytes.
///
/// `on_control` receives each byte of the original compressed control gzip member
/// once, in order, including the gzip header and trailer. It does not receive
/// signature or data member bytes and may be called before a later validation error.
/// The returned `.PKGINFO` is limited to 1 MiB.
///
/// # Errors
///
/// Format failures are `InvalidData` or `UnexpectedEof`; source I/O errors are unchanged.
pub fn inspect_for_index(
    reader: impl Read,
    on_control: impl FnMut(&[u8]),
) -> io::Result<(Apk, Vec<u8>)> {
    let mut pkginfo = Vec::new();
    let apk = inspect_package(reader, on_control, |bytes| pkginfo = bytes)?;
    Ok((apk, pkginfo))
}

fn inspect_package(
    reader: impl Read,
    on_control: impl FnMut(&[u8]),
    mut on_pkginfo: impl FnMut(Vec<u8>),
) -> io::Result<Apk> {
    let mut input = PackageBytes {
        reader: BufReader::new(reader),
        total: Sha256::new(),
        member: Sha256::new(),
        size: 0,
        section: Section::Signature,
        on_control,
    };
    let mut signature = None;
    let count = decode(&mut input, Section::Signature, |entry, tar| {
        let Some(algorithm) = signature_algorithm(entry.path) else {
            return Err(invalid("invalid APK signature entry name"));
        };
        validate_signature_entry(&entry)?;
        if entry.first && algorithm == b"RSA256" {
            signature = Some(Signature {
                name: entry.path.to_vec(),
                bytes: tar.read_body(entry.size, MAX_SIGNATURE)?,
            });
        } else {
            tar.skip_body(entry.size)?;
        }
        Ok(())
    })?;
    if count == 0 {
        return Err(invalid("missing APK signature entry"));
    }
    if count != 1 {
        signature = None;
    }
    let control_offset = input.size;

    let mut expected_data = None;
    let mut control_paths = HashSet::<Box<[u8]>>::new();
    input.section = Section::Control;
    decode(&mut input, Section::Control, |entry, tar| {
        if !entry.regular()
            || !entry.path.starts_with(b".")
            || entry.path.contains(&b'/')
            || entry.path.starts_with(b".SIGN.")
            || entry.path == b".INSTALL"
        {
            return Err(invalid("invalid APK control entry"));
        }
        // `entry.path` already incorporates the local PAX path override.
        if !control_paths.insert(entry.path.into()) {
            return Err(invalid("duplicate APK control entry"));
        }
        if entry.path == b".PKGINFO" {
            let pkginfo = tar.read_body(entry.size, MAX_PKGINFO)?;
            expected_data = Some(data_hash(&pkginfo)?);
            on_pkginfo(pkginfo);
        } else {
            tar.skip_body(entry.size)?;
        }
        Ok(())
    })?;
    let control_sha256 = input.member.finalize_reset().into();
    let expected_data = expected_data.ok_or_else(|| invalid("missing APK .PKGINFO"))?;

    input.section = Section::Data;
    decode(&mut input, Section::Data, |entry, tar| {
        if is_reserved(entry.path) {
            return Err(invalid("APK control or signature entry in data member"));
        }
        tar.skip_body(entry.size)
    })?;
    let data_sha256: [u8; 32] = input.member.finalize().into();
    if !input.reader.fill_buf()?.is_empty() {
        return Err(invalid("trailing bytes after APK data member"));
    }
    if data_sha256 != expected_data {
        return Err(invalid(
            "APK datahash does not match compressed data member",
        ));
    }

    Ok(Apk {
        size: input.size,
        sha256: input.total.finalize().into(),
        control_offset,
        control_sha256,
        data_sha256,
        signature,
    })
}

/// Reads the single RSA256 signature from an APK v2 index's first gzip member.
///
/// Checks the entry name against `key` and leaves the following compressed index
/// body unread. The caller must verify the returned signature against that body.
///
/// # Errors
///
/// Returns an error for a malformed or oversized signature member, a missing or
/// unexpected signature entry, or a read failure.
pub fn read_index_signature(reader: &mut impl BufRead, key: &ApkPublicKey) -> io::Result<Vec<u8>> {
    let mut signature = Vec::new();
    index_signature(reader, Some((key.signature_name(), &mut signature)))?;
    Ok(signature)
}

/// Skips one bounded RSA256 signature member, leaving the compressed index body unread.
///
/// This checks structure only. It does not authenticate the index or its signing identity.
///
/// # Errors
///
/// Returns an error for a malformed or oversized signature member, a missing or
/// non-RSA256 signature entry, or a read failure.
pub fn skip_index_signature(reader: &mut impl BufRead) -> io::Result<()> {
    index_signature(reader, None)
}

fn index_signature(
    reader: &mut impl BufRead,
    mut capture: Option<(&str, &mut Vec<u8>)>,
) -> io::Result<()> {
    let count = decode(reader, Section::Signature, |entry, tar| {
        if !entry.first || signature_algorithm(entry.path) != Some(b"RSA256") {
            return Err(invalid("expected one APK index RSA256 signature entry"));
        }
        validate_signature_entry(&entry)?;
        if let Some((name, signature)) = capture.as_mut() {
            if entry.path != name.as_bytes() {
                return Err(invalid("unexpected APK index RSA256 signature name"));
            }
            tar.read_body_into(entry.size, MAX_SIGNATURE, signature)
        } else {
            tar.skip_body(entry.size)
        }
    })?;
    if count == 0 {
        return Err(invalid("missing APK index RSA256 signature entry"));
    }
    Ok(())
}

fn validate_signature_entry(entry: &Entry<'_>) -> io::Result<()> {
    if !entry.regular() || entry.size == 0 || entry.size > MAX_SIGNATURE {
        return Err(invalid("invalid APK signature entry"));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Signature,
    Control,
    Data,
}

impl Section {
    fn limit(self) -> u64 {
        match self {
            Self::Signature => 8 * 1024 * 1024,
            Self::Control => 32 * 1024 * 1024,
            Self::Data => 32 * 1024 * 1024 * 1024,
        }
    }

    fn entry_limit(self) -> usize {
        match self {
            Self::Signature => 64,
            Self::Control => 4096,
            Self::Data => 1_000_000,
        }
    }
}

struct PackageBytes<R, F> {
    reader: BufReader<R>,
    total: Sha256,
    member: Sha256,
    size: u64,
    section: Section,
    on_control: F,
}

impl<R: Read, F: FnMut(&[u8])> Read for PackageBytes<R, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        read_buffered(self, out)
    }
}

impl<R: Read, F: FnMut(&[u8])> BufRead for PackageBytes<R, F> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.reader.fill_buf()
    }

    fn consume(&mut self, size: usize) {
        // Observe only bytes consumed by this decoder, not read-ahead into the next member.
        let bytes = &self.reader.buffer()[..size];
        self.total.update(bytes);
        if self.section != Section::Signature {
            self.member.update(bytes);
        }
        if self.section == Section::Control && !bytes.is_empty() {
            (self.on_control)(bytes);
        }
        self.reader.consume(size);
        self.size += size as u64;
    }
}

struct Compressed<R> {
    reader: R,
    remaining: u64,
    source_error: Option<io::Error>,
}

type MemberTar<'a, R> = Tar<GzDecoder<&'a mut Compressed<R>>>;

fn decode<R: BufRead>(
    reader: R,
    section: Section,
    visit: impl FnMut(Entry<'_>, &mut MemberTar<'_, R>) -> io::Result<()>,
) -> io::Result<usize> {
    let limit = section.limit();
    let mut compressed = Compressed {
        reader,
        // Leave room for DEFLATE framing, but bound work before any output as well.
        remaining: limit + limit / 16,
        source_error: None,
    };
    let result = Tar::new(GzDecoder::new(&mut compressed), limit).entries(section, visit);
    result.map_err(|error| {
        compressed.source_error.unwrap_or_else(|| {
            // flate2 reports malformed gzip as InvalidInput. Keep physical
            // InvalidInput errors distinct.
            if error.kind() == io::ErrorKind::InvalidInput {
                io::Error::new(io::ErrorKind::InvalidData, error)
            } else {
                error
            }
        })
    })
}

fn read_buffered(reader: &mut impl BufRead, out: &mut [u8]) -> io::Result<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    let buf = reader.fill_buf()?;
    let size = buf.len().min(out.len());
    out[..size].copy_from_slice(&buf[..size]);
    reader.consume(size);
    Ok(size)
}

impl<R: BufRead> Read for Compressed<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        read_buffered(self, out)
    }
}

impl<R: BufRead> BufRead for Compressed<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.remaining == 0 {
            return Err(invalid("compressed APK member exceeds size limit"));
        }
        match self.reader.fill_buf() {
            Ok(buf) => Ok(&buf[..(buf.len() as u64).min(self.remaining) as usize]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Err(error),
            Err(error) => {
                let kind = error.kind();
                self.source_error = Some(error);
                Err(kind.into())
            }
        }
    }

    fn consume(&mut self, size: usize) {
        self.reader.consume(size);
        self.remaining -= size as u64;
    }
}

struct Tar<R> {
    reader: R,
    remaining: u64,
    scratch: [u8; 32 * 1024],
}

struct Entry<'a> {
    path: &'a [u8],
    kind: u8,
    size: u64,
    first: bool,
}

impl Entry<'_> {
    fn regular(&self) -> bool {
        matches!(self.kind, b'0' | b'7')
    }
}

impl<R: Read> Tar<R> {
    fn new(reader: R, remaining: u64) -> Self {
        Self {
            reader,
            remaining,
            scratch: [0; 32 * 1024],
        }
    }

    fn entries(
        mut self,
        section: Section,
        mut visit: impl FnMut(Entry<'_>, &mut Self) -> io::Result<()>,
    ) -> io::Result<usize> {
        let mut count = 0;
        let mut tail = 0;
        let mut pax = Vec::new();
        let mut block = [0; BLOCK];
        while self.read_block(&mut block)? {
            if block == [0; BLOCK] {
                if section != Section::Data || !pax.is_empty() || tail == MAX_TAR_TAIL {
                    return Err(invalid("unexpected APK tar end record"));
                }
                tail += 1;
                continue;
            }
            if tail != 0 {
                return Err(invalid("nonzero bytes after APK tar end record"));
            }
            if count == section.entry_limit() {
                return Err(invalid("too many entries in APK segment"));
            }

            let mut name = [0; 256];
            let header = parse_header(&block, &mut name)?;
            if header.kind == b'x' {
                if !pax.is_empty() || header.size == 0 || !header.link.is_empty() {
                    return Err(invalid("invalid APK local pax header"));
                }
                // GNU tar gives its local pax headers placeholder names such as
                // ./PaxHeaders/.PKGINFO; that prefix is not an entry's path.
                validate_path(
                    header.path.strip_prefix(b"./").unwrap_or(header.path),
                    false,
                )?;
                self.read_body_into(header.size, MAX_PAX, &mut pax)?;
                self.padding(header.size)?;
                continue;
            }

            let attrs = parse_pax(&pax)?;
            let directory = header.kind == b'5';
            validate_path(header.path, directory || attrs.path.is_some())?;
            let path = attrs.path.unwrap_or(header.path);
            validate_path(path, directory)?;
            if (section == Section::Data && is_reserved(header.path))
                || (section == Section::Control
                    && header.path == b".PKGINFO"
                    && path != header.path)
            {
                return Err(invalid("APK pax path hides a reserved tar name"));
            }
            if attrs.link.is_some() && !matches!(header.kind, b'1' | b'2') {
                return Err(invalid("APK pax linkpath on a non-link entry"));
            }
            let link = attrs.link.unwrap_or(header.link);
            match header.kind {
                b'0' | b'7' if link.is_empty() => {}
                b'1' if header.size == 0 => validate_path(link, false)?,
                b'2' if header.size == 0 => validate_symlink(path, link)?,
                b'3'..=b'6' if header.size == 0 && link.is_empty() => {}
                _ => return Err(invalid("unsupported or malformed APK tar entry")),
            }
            visit(
                Entry {
                    path,
                    kind: header.kind,
                    size: header.size,
                    first: count == 0,
                },
                &mut self,
            )?;
            self.padding(header.size)?;
            pax.clear();
            count += 1;
        }
        if !pax.is_empty() {
            return Err(invalid("APK pax header has no following entry"));
        }
        if section == Section::Data && tail < 2 {
            return Err(invalid("missing APK data tar end records"));
        }
        Ok(count)
    }

    fn reserve(&mut self, bytes: u64) -> io::Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or_else(|| invalid("uncompressed APK member exceeds size limit"))?;
        Ok(())
    }

    fn read_block(&mut self, block: &mut [u8; BLOCK]) -> io::Result<bool> {
        let count = loop {
            match self.reader.read(block) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if count == 0 {
            return Ok(false);
        }
        self.reserve(BLOCK as u64)?;
        self.reader.read_exact(&mut block[count..])?;
        Ok(true)
    }

    fn read_body(&mut self, size: u64, limit: u64) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.read_body_into(size, limit, &mut bytes)?;
        Ok(bytes)
    }

    fn read_body_into(&mut self, size: u64, limit: u64, bytes: &mut Vec<u8>) -> io::Result<()> {
        if size > limit {
            return Err(invalid("APK tar metadata exceeds size limit"));
        }
        self.reserve(size)?;
        bytes.resize(size as usize, 0);
        self.reader.read_exact(bytes)
    }

    fn skip_body(&mut self, mut size: u64) -> io::Result<()> {
        self.reserve(size)?;
        while size != 0 {
            let chunk = size.min(self.scratch.len() as u64) as usize;
            self.reader.read_exact(&mut self.scratch[..chunk])?;
            size -= chunk as u64;
        }
        Ok(())
    }

    fn padding(&mut self, size: u64) -> io::Result<()> {
        let remainder = (size % BLOCK as u64) as usize;
        if remainder != 0 {
            let length = BLOCK - remainder;
            self.reserve(length as u64)?;
            let padding = &mut self.scratch[..length];
            self.reader.read_exact(padding)?;
            if padding.iter().any(|&byte| byte != 0) {
                return Err(invalid("nonzero APK tar entry padding"));
            }
        }
        Ok(())
    }
}

struct Header<'a> {
    path: &'a [u8],
    link: &'a [u8],
    kind: u8,
    size: u64,
}

fn parse_header<'a>(block: &'a [u8; BLOCK], path: &'a mut [u8; 256]) -> io::Result<Header<'a>> {
    let checksum = block[..148]
        .iter()
        .chain(&block[156..])
        .map(|&byte| u64::from(byte))
        .sum::<u64>()
        + 8 * u64::from(b' ');
    if block[0] == 0 || checksum != octal(&block[148..156])? {
        return Err(invalid("invalid APK tar header checksum or name"));
    }
    for field in [
        &block[100..108],
        &block[108..116],
        &block[116..124],
        &block[136..148],
        &block[329..337],
        &block[337..345],
    ] {
        octal(field)?;
    }
    let kind = block[156];
    let name = tar_string(&block[..100])?;
    let prefix = match &block[257..265] {
        b"ustar\x0000" if kind != b'x' => tar_string(&block[345..500])?,
        b"ustar\x0000" | b"ustar  \0" if block[345] == 0 => b"",
        _ => return Err(invalid("unsupported APK tar header format")),
    };
    let path = if prefix.is_empty() {
        name
    } else {
        path[..prefix.len()].copy_from_slice(prefix);
        path[prefix.len()] = b'/';
        let offset = prefix.len() + 1;
        path[offset..offset + name.len()].copy_from_slice(name);
        &path[..offset + name.len()]
    };
    Ok(Header {
        path,
        link: tar_string(&block[157..257])?,
        kind,
        size: octal(&block[124..136])?,
    })
}

fn tar_string(field: &[u8]) -> io::Result<&[u8]> {
    if let Some(end) = field.iter().position(|&byte| byte == 0) {
        if field[end..].iter().any(|&byte| byte != 0) {
            return Err(invalid("invalid APK tar string padding"));
        }
        Ok(&field[..end])
    } else {
        Ok(field)
    }
}

fn octal(field: &[u8]) -> io::Result<u64> {
    let end = field
        .iter()
        .position(|&byte| byte == 0 || byte == b' ')
        .unwrap_or(field.len());
    if field[end..].iter().any(|&byte| byte != 0 && byte != b' ') {
        return Err(invalid("invalid APK tar numeric field"));
    }
    field[..end].iter().try_fold(0, |value, byte| match byte {
        b'0'..=b'7' => Ok(value * 8 + u64::from(byte - b'0')),
        _ => Err(invalid("invalid APK tar numeric field")),
    })
}

#[derive(Default)]
struct Pax<'a> {
    path: Option<&'a [u8]>,
    link: Option<&'a [u8]>,
}

fn parse_pax(mut bytes: &[u8]) -> io::Result<Pax<'_>> {
    let mut pax = Pax::default();
    while !bytes.is_empty() {
        let invalid_record = || invalid("malformed APK pax record");
        let space = bytes
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or_else(invalid_record)?;
        let length = bytes[..space]
            .iter()
            .try_fold(0_usize, |n, &byte| match byte {
                b'0'..=b'9' => n.checked_mul(10)?.checked_add(usize::from(byte - b'0')),
                _ => None,
            })
            .ok_or_else(invalid_record)?;
        if space == 0 || length <= space + 1 || length > bytes.len() || bytes[length - 1] != b'\n' {
            return Err(invalid_record());
        }
        let record = &bytes[space + 1..length - 1];
        let equal = record
            .iter()
            .position(|&byte| byte == b'=')
            .ok_or_else(invalid_record)?;
        let (key, value) = (&record[..equal], &record[equal + 1..]);
        if key.is_empty() || key.iter().any(|byte| !byte.is_ascii_graphic()) {
            return Err(invalid_record());
        }
        match key {
            b"path" if pax.path.is_none() => pax.path = Some(value),
            b"linkpath" if pax.link.is_none() => pax.link = Some(value),
            b"path" | b"linkpath" => return Err(invalid("duplicate APK pax path or linkpath")),
            b"atime"
            | b"ctime"
            | b"mtime"
            | b"uid"
            | b"gid"
            | b"uname"
            | b"gname"
            | b"charset"
            | b"hdrcharset"
            | b"comment"
            | b"SCHILY.acl.access"
            | b"SCHILY.acl.default" => {}
            key if key.starts_with(b"APK-TOOLS.checksum.") || key.starts_with(b"SCHILY.xattr.") => {
            }
            // In particular, size and sparse-map overrides would let another
            // tar reader interpret different entry boundaries than apk-tools.
            _ => return Err(invalid("unsupported APK pax record")),
        }
        bytes = &bytes[length..];
    }
    Ok(pax)
}

fn validate_path(path: &[u8], directory: bool) -> io::Result<()> {
    validate_path_bytes(path)?;
    let path = if directory {
        path.strip_suffix(b"/").unwrap_or(path)
    } else {
        path
    };
    if path
        .split(|&byte| byte == b'/')
        .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(invalid("unsafe APK tar path"));
    }
    Ok(())
}

fn validate_path_bytes(path: &[u8]) -> io::Result<()> {
    if path.is_empty()
        || path.len() > MAX_PATH
        || path
            .iter()
            .any(|&byte| byte == b'\\' || byte.is_ascii_control())
    {
        return Err(invalid("invalid APK tar path"));
    }
    Ok(())
}

fn validate_symlink(path: &[u8], target: &[u8]) -> io::Result<()> {
    validate_path_bytes(target)?;
    // An absolute symlink is rooted at the package's install root. Relative
    // links may use `..` (common under usr/lib), but cannot walk above that root.
    let (target, mut depth) = if let Some(target) = target.strip_prefix(b"/") {
        (target, 0)
    } else {
        (target, path.iter().filter(|&&byte| byte == b'/').count())
    };
    for part in target.split(|&byte| byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." if depth == 0 => return Err(invalid("unsafe APK symbolic link target")),
            b".." => depth -= 1,
            _ => depth += 1,
        }
    }
    Ok(())
}

fn is_reserved(path: &[u8]) -> bool {
    path == b".PKGINFO" || path.starts_with(b".SIGN.")
}

fn signature_algorithm(path: &[u8]) -> Option<&[u8]> {
    let suffix = path.strip_prefix(b".SIGN.")?;
    let dot = suffix.iter().position(|&byte| byte == b'.')?;
    let (algorithm, key) = (&suffix[..dot], &suffix[dot + 1..]);
    (matches!(algorithm, b"DSA" | b"RSA" | b"RSA256" | b"RSA512")
        && !matches!(key, b"" | b"." | b"..")
        && !key.contains(&b'/'))
    .then_some(algorithm)
}

fn data_hash(pkginfo: &[u8]) -> io::Result<[u8; 32]> {
    let pkginfo = pkginfo
        .strip_suffix(b"\n")
        .ok_or_else(|| invalid("invalid APK .PKGINFO"))?;
    if pkginfo.contains(&0) {
        return Err(invalid("invalid APK .PKGINFO"));
    }
    let mut digest = None;
    for line in pkginfo.split(|&byte| byte == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let separator = line
            .windows(3)
            .position(|window| window == b" = ")
            .ok_or_else(|| invalid("invalid APK .PKGINFO record"))?;
        if &line[..separator] == b"datahash" {
            if digest.is_some() {
                return Err(invalid("duplicate APK datahash"));
            }
            let mut hash = [0; 32];
            let encoded = &line[separator + 3..];
            let bad_hash = || invalid("invalid APK datahash");
            if encoded.len() != 2 * hash.len() {
                return Err(bad_hash());
            }
            for (byte, &[high, low]) in hash.iter_mut().zip(encoded.as_chunks::<2>().0) {
                let high = char::from(high).to_digit(16).ok_or_else(bad_hash)?;
                let low = char::from(low).to_digit(16).ok_or_else(bad_hash)?;
                *byte = ((high << 4) | low) as u8;
            }
            digest = Some(hash);
        }
    }
    digest.ok_or_else(|| invalid("missing APK datahash"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut encoded = String::with_capacity(2 * bytes.len());
        for byte in bytes {
            write!(encoded, "{byte:02x}").unwrap();
        }
        encoded
    }

    fn gzip(tar: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(tar).unwrap();
        encoder.finish().unwrap()
    }

    fn entry_header(name: &str, kind: u8, link: &str, size: usize) -> [u8; BLOCK] {
        let mut header = [0; BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        header[148..156].fill(b' ');
        header[156] = kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..265].copy_from_slice(b"ustar\x0000");
        let checksum = header.iter().map(|&byte| u32::from(byte)).sum::<u32>();
        header[148..154].copy_from_slice(format!("{checksum:06o}").as_bytes());
        header[154] = 0;
        header
    }

    fn entry(tar: &mut Vec<u8>, name: &str, kind: u8, link: &str, data: &[u8]) {
        let header = entry_header(name, kind, link, data.len());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        tar.resize(tar.len().next_multiple_of(BLOCK), 0);
    }

    #[test]
    #[ignore = "streaming RSS check with a 64 MiB on-disk APK payload"]
    fn streams_a_large_apk_without_buffering_its_members() -> io::Result<()> {
        use std::io::{Seek as _, SeekFrom};

        const CHUNK: usize = 64 * 1024;
        const CHUNKS: usize = 1024;
        let mut data = tempfile::tempfile()?;
        let digest = {
            let mut writer = GzEncoder::new(&mut data, Compression::none());
            writer.write_all(&entry_header("usr/bin/large", b'0', "", CHUNK * CHUNKS))?;
            let mut chunk = [b'x'; CHUNK];
            for _ in 0..CHUNKS {
                writer.write_all(&chunk)?;
            }
            writer.write_all(&[0; 2 * BLOCK])?;
            writer.finish()?;
            data.seek(SeekFrom::Start(0))?;
            let mut digest = Sha256::new();
            loop {
                let count = data.read(&mut chunk)?;
                if count == 0 {
                    break;
                }
                digest.update(&chunk[..count]);
            }
            <[u8; 32]>::from(digest.finalize())
        };
        data.seek(SeekFrom::Start(0))?;
        let info = format!("pkgname = large\ndatahash = {}\n", hex(&digest));
        let prefix = archive(&signature(), &file(".PKGINFO", info.as_bytes()), &[]);
        let input = prefix.as_slice().chain(data);
        let apk = inspect(input)?;
        assert_eq!(apk.data_sha256, digest);
        assert!(apk.size >= (CHUNK * CHUNKS) as u64);
        Ok(())
    }

    fn end_tar(mut tar: Vec<u8>) -> Vec<u8> {
        tar.resize(tar.len() + 2 * BLOCK, 0);
        tar
    }

    fn file(name: &str, body: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        entry(&mut tar, name, b'0', "", body);
        tar
    }

    fn signature() -> Vec<u8> {
        file(".SIGN.RSA.worker.rsa.pub", b"untrusted signature")
    }

    fn pkginfo(data_member: &[u8]) -> String {
        format!(
            "# Generated by test\npkgname = test\npkgver = 1.0-r0\ndatahash = {}\n",
            hex(&Sha256::digest(data_member))
        )
    }

    fn control(data_member: &[u8]) -> Vec<u8> {
        file(".PKGINFO", pkginfo(data_member).as_bytes())
    }

    fn archive(signature_tar: &[u8], control_tar: &[u8], data_member: &[u8]) -> Vec<u8> {
        [
            &gzip(signature_tar)[..],
            &gzip(control_tar)[..],
            data_member,
        ]
        .concat()
    }

    fn invalid_archive(bytes: &[u8], case: &str) {
        let kind = inspect(bytes).unwrap_err().kind();
        assert!(
            matches!(
                kind,
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ),
            "{case}: expected a format error, got {kind:?}"
        );
    }

    #[test]
    fn reads_an_alpine_repository_apk() {
        let bytes = include_bytes!("../../../../obsr-repostore/tests/data/alpine-keys-2.5-r0.apk");
        let apk = inspect(bytes.as_slice()).unwrap();
        assert_eq!(apk.size, bytes.len() as u64);
        assert_eq!(apk.sha256, <[u8; 32]>::from(Sha256::digest(bytes)));
        assert_eq!(apk.control_offset, 721);
        assert_eq!(
            hex(&apk.control_sha256),
            "7ec00f6261bc6f8ee02e40ddd849cfaf2a86fb813d26fb288c61f0205046ad91"
        );
        assert_eq!(
            hex(&apk.data_sha256),
            "c72f1654a3503e252d02681b55c7074c6620310333523d8830ec3edb199e5327"
        );
    }

    #[test]
    fn hashes_exact_members_and_ignores_worker_signature_for_payload_identity() {
        let sig = signature();
        let data = gzip(&end_tar(file("usr/share/test", b"contents")));
        let control = control(&data);
        let bytes = archive(&sig, &control, &data);
        let apk = inspect(bytes.as_slice()).unwrap();
        let replacement = archive(
            &file(".SIGN.RSA512.replacement.rsa.pub", b"different signature"),
            &control,
            &data,
        );
        assert!(apk.same_payload(&inspect(replacement.as_slice()).unwrap()));
        assert_ne!(apk.sha256, <[u8; 32]>::from(Sha256::digest(&replacement)));
        assert_eq!(apk.control_offset, gzip(&sig).len() as u64);
        assert_eq!(
            apk.control_sha256,
            <[u8; 32]>::from(Sha256::digest(gzip(&control)))
        );
        assert_eq!(apk.data_sha256, <[u8; 32]>::from(Sha256::digest(&data)));

        // Changing a gzip header changes the bytes authenticated by the package,
        // even though it has no effect on its extracted file content.
        let mut recompressed = bytes;
        recompressed[apk.control_offset as usize + 4] = 1;
        assert!(!apk.same_payload(&inspect(recompressed.as_slice()).unwrap()));
    }

    #[test]
    fn indexes_only_original_control_bytes_and_keeps_pkginfo_verbatim() {
        struct Chunked<'a>(&'a [u8]);

        impl Read for Chunked<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                let len = out.len().min(7);
                self.0.read(&mut out[..len])
            }
        }

        let data = gzip(&end_tar(file("usr/bin/test", b"test")));
        let metadata = pkginfo(&data);
        let mut control_tar = file(".trigger", b"script");
        control_tar.extend_from_slice(&file(".PKGINFO", metadata.as_bytes()));
        let mut control_member = gzip(&control_tar);
        control_member[4..8].copy_from_slice(&42_u32.to_le_bytes());
        let package = [&gzip(&signature())[..], &control_member, &data].concat();

        for chunked in [false, true] {
            let mut seen = Vec::new();
            let (apk, info) = if chunked {
                inspect_for_index(Chunked(&package), |bytes| seen.extend_from_slice(bytes))
            } else {
                inspect_for_index(package.as_slice(), |bytes| seen.extend_from_slice(bytes))
            }
            .unwrap();
            assert_eq!(seen, control_member);
            assert_eq!(info, metadata.as_bytes());
            assert!(apk.same_payload(&inspect(package.as_slice()).unwrap()));
        }
    }

    #[test]
    fn reads_exactly_one_expected_index_signature_member() {
        let name = ".SIGN.RSA256.expected.rsa.pub";
        let raw_signature = b"signature bytes".as_slice();
        let member = file(name, raw_signature);
        let body = gzip(&end_tar(file("APKINDEX", b"index contents")));
        let bytes = [&gzip(&member)[..], &body].concat();

        let mut input = BufReader::new(bytes.as_slice());
        let mut captured = Vec::new();
        index_signature(&mut input, Some((name, &mut captured))).unwrap();
        assert_eq!(captured.as_slice(), raw_signature);
        assert_eq!(input.fill_buf().unwrap(), body.as_slice());

        let mut input = bytes.as_slice();
        skip_index_signature(&mut input).unwrap();
        assert_eq!(input, body.as_slice());

        let wrong_name = ".SIGN.RSA256.other.rsa.pub";
        let error =
            index_signature(&mut bytes.as_slice(), Some((wrong_name, &mut captured))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        for invalid in [
            gzip(&[]),
            gzip(&[&member[..], &member].concat()),
            gzip(&signature()),
            gzip(&file(name, &vec![1; MAX_SIGNATURE as usize + 1])),
        ] {
            let error = skip_index_signature(&mut invalid.as_slice()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn rejects_wrong_section_layout_v3_and_trailing_bytes() {
        let sig = signature();
        let data = gzip(&end_tar(file("usr/bin/test", b"test")));
        let ctrl = control(&data);
        let bytes = archive(&sig, &ctrl, &data);

        for (case, malformed) in [
            ("APK v3", b"ADB.package.v3".to_vec()),
            ("no signature member", [&gzip(&ctrl)[..], &data].concat()),
            ("empty signature member", archive(b"", &ctrl, &data)),
            ("control entry in signature", archive(&ctrl, &ctrl, &data)),
            (
                "data entry in control",
                archive(&sig, &file("usr/file", b"x"), &data),
            ),
            ("extra gzip member", [&bytes[..], &gzip(b"")].concat()),
            ("extra trailing zero", [&bytes[..], &[0]].concat()),
            (
                "signature tar terminator",
                archive(&end_tar(sig.clone()), &ctrl, &data),
            ),
            (
                "control tar terminator",
                archive(&sig, &end_tar(ctrl.clone()), &data),
            ),
        ] {
            invalid_archive(&malformed, case);
        }
        assert_eq!(
            inspect(&bytes[..bytes.len() - 1]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn requires_a_unique_pkginfo_and_exact_compressed_datahash() {
        let sig = signature();
        let data = gzip(&end_tar(file("usr/bin/test", b"test")));
        let meta = pkginfo(&data);
        let uncompressed = end_tar(file("usr/bin/test", b"test"));
        for (case, bad_meta) in [
            ("missing datahash", "pkgname = test\n".to_owned()),
            (
                "duplicate datahash",
                format!("{meta}{}", meta.lines().last().unwrap()) + "\n",
            ),
            ("nonexact datahash", format!("{}00\n", meta.trim_end())),
            ("hash of uncompressed data", pkginfo(&uncompressed)),
            (
                "invalid datahash",
                format!("datahash = {}\n", "gg".repeat(32)),
            ),
        ] {
            invalid_archive(
                &archive(&sig, &file(".PKGINFO", bad_meta.as_bytes()), &data),
                case,
            );
        }
        let ctrl = file(".PKGINFO", meta.as_bytes());
        invalid_archive(
            &archive(&sig, &[&ctrl[..], &ctrl].concat(), &data),
            "duplicate .PKGINFO",
        );
        invalid_archive(
            &archive(&sig, &file(".trigger", b"unused"), &data),
            "missing .PKGINFO",
        );

        let mut modified = data;
        modified[4] ^= 1;
        invalid_archive(&archive(&sig, &ctrl, &modified), "modified compressed data");
        let trailer_start = modified.len() - 8;
        modified[trailer_start] ^= 1;
        invalid_archive(
            &archive(&sig, &control(&modified), &modified),
            "invalid gzip CRC even with matching digest",
        );
    }

    #[test]
    fn rejects_duplicate_control_scripts_after_resolving_pax_paths() {
        let sig = signature();
        let data = gzip(&end_tar(file("usr/bin/test", b"test")));
        let ctrl = control(&data);
        let first = file(".post-install", b"first script");
        let second = file(".post-install", b"second script");
        let mut pax_aliases = ctrl.clone();
        for (name, script) in [
            (".original-first", b"first script".as_slice()),
            (".original-second", b"second script".as_slice()),
        ] {
            entry(
                &mut pax_aliases,
                "./PaxHeaders/script",
                b'x',
                "",
                b"22 path=.post-install\n",
            );
            entry(&mut pax_aliases, name, b'0', "", script);
        }
        for control in [[ctrl.as_slice(), &first, &second].concat(), pax_aliases] {
            let error = inspect(archive(&sig, &control, &data).as_slice()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "duplicate APK control entry");
        }

        let distinct = [
            ctrl.as_slice(),
            &first,
            &file(".pre-install", b"second script"),
        ]
        .concat();
        inspect(archive(&sig, &distinct, &data).as_slice()).unwrap();
    }

    #[test]
    fn validates_tar_checksums_padding_and_final_records() {
        let sig = signature();
        let regular = file("usr/bin/test", b"x");
        let mut bad_checksum = end_tar(regular.clone());
        bad_checksum[1] ^= 1;
        let mut bad_padding = end_tar(regular.clone());
        bad_padding[BLOCK + 1] = 1;
        let mut bad_end = end_tar(regular.clone());
        bad_end.push(0);
        let mut hidden_entry = end_tar(regular.clone());
        hidden_entry.extend_from_slice(&regular);
        let mut single_end = regular.clone();
        single_end.resize(single_end.len() + BLOCK, 0);
        for (case, malformed) in [
            ("bad tar checksum", bad_checksum),
            ("nonzero file padding", bad_padding),
            ("partial end record", bad_end),
            ("entry after end records", hidden_entry),
            ("single end record", single_end),
            ("missing end records", regular),
        ] {
            let data = gzip(&malformed);
            invalid_archive(&archive(&sig, &control(&data), &data), case);
        }
    }

    #[test]
    fn accepts_alpine_local_pax_but_rejects_ambiguous_or_unsafe_paths() {
        let sig = signature();
        let mut tar = Vec::new();
        entry(
            &mut tar,
            "./PaxHeaders/link",
            b'x',
            "",
            b"11 ctime=0\n11 atime=0\n22 path=usr/bin/alias\n24 linkpath=../lib/real\n",
        );
        entry(&mut tar, "usr/bin/link", b'2', "", b"");
        let data = gzip(&end_tar(tar));
        inspect(archive(&sig, &control(&data), &data).as_slice()).unwrap();

        for (case, malformed) in [
            ("parent path", file("usr/../escape", b"x")),
            ("absolute path", file("/etc/escape", b"x")),
            ("data metadata", file(".PKGINFO", b"x")),
            ("dangling local pax", {
                let mut tar = Vec::new();
                entry(&mut tar, "./PaxHeaders/file", b'x', "", b"11 ctime=0\n");
                tar
            }),
            ("invalid pax record length", local_pax(b"20 path=a\n")),
            ("pax path escapes", local_pax(b"15 path=../bad\n")),
            ("pax duplicates path", local_pax(b"10 path=a\n10 path=b\n")),
            ("pax size overrides header", local_pax(b"10 size=1\n")),
            ("pax empty link target", local_pax(b"13 linkpath=\n")),
            ("oversized pax", local_pax(&vec![0; MAX_PAX as usize + 1])),
            ("symlink escapes", {
                let mut tar = Vec::new();
                entry(&mut tar, "usr/link", b'2', "../../outside", b"");
                tar
            }),
        ] {
            let data = gzip(&end_tar(malformed));
            invalid_archive(&archive(&sig, &control(&data), &data), case);
        }
    }

    fn local_pax(pax: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        entry(&mut tar, "./PaxHeaders/file", b'x', "", pax);
        entry(&mut tar, "usr/bin/file", b'0', "", b"x");
        tar
    }

    #[test]
    fn does_not_reclassify_source_io_errors_as_malformed_archives() {
        struct FailingRead;

        impl Read for FailingRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source failure",
                ))
            }
        }

        let data = gzip(&end_tar(file("usr/bin/test", b"test")));
        let bytes = archive(&signature(), &control(&data), &data);
        for limit in [0, bytes.len() - 4, bytes.len()] {
            let source = (&bytes[..limit]).chain(FailingRead);
            let error = inspect(source).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "source failure");
        }
    }
}
