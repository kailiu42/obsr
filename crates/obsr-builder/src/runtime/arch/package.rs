// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::{self, BufRead as _, BufReader, Cursor, Read, Seek as _},
    os::unix::ffi::OsStrExt as _,
    path::Path,
};

use anyhow::{Context as _, Result, bail, ensure};
use md5::{Digest as _, Md5};
use tar::{EntryType, Header};

use crate::core::arch::{PackageInfo, package_name, parse_pkginfo, version_parts};

const WINDOW: usize = 64 * 1024 * 1024;
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_MEMBERS: usize = 250_000;
const MAX_EXPANDED: u64 = 64 * 1024 * 1024 * 1024;
const PROGRESS_BYTES: u64 = 1024 * 1024;

pub(super) fn source_stem(name: &str) -> Option<&str> {
    let (stem, extension) = name.rsplit_once(".src.tar.")?;
    matches!(extension, "gz" | "xz" | "zst").then_some(stem)
}

pub(super) fn binary_stem(name: &str) -> Option<&str> {
    let (stem, extension) = name.rsplit_once(".pkg.tar.")?;
    matches!(extension, "gz" | "xz" | "zst").then_some(stem)
}

pub(in crate::runtime) fn open_archive<'a>(input: impl Read + 'a) -> Result<Box<dyn Read + 'a>> {
    decode(input, None, WINDOW)
}

pub(crate) fn open_boot_archive<'a>(
    input: impl Read + 'a,
    window: usize,
) -> Result<Box<dyn Read + 'a>> {
    decode(input, None, window)
}

fn decode<'a>(
    input: impl Read + 'a,
    extension: Option<&str>,
    window: usize,
) -> Result<Box<dyn Read + 'a>> {
    let mut input = BufReader::new(input);
    // Callers can pass arbitrary Read implementations, including readers that
    // return one byte at a time. Replay the probe without losing any bytes.
    let mut magic = [0; 6];
    input.read_exact(&mut magic)?;
    let encoding = if magic.starts_with(&[0x1f, 0x8b]) {
        "gz"
    } else if magic == [0xfd, b'7', b'z', b'X', b'Z', 0] {
        "xz"
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        "zst"
    } else {
        "tar"
    };
    ensure!(
        extension.is_none_or(|expected| encoding == expected),
        "Arch archive compression does not match its filename"
    );
    let input = Cursor::new(magic).chain(input);
    Ok(match encoding {
        "gz" => Box::new(flate2::bufread::MultiGzDecoder::new(input)),
        "xz" => Box::new(lzma_rust2::XzReader::new_mem_limit(
            input,
            true,
            (window / 1024) as u32,
        )),
        "zst" => {
            let mut decoder =
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(input, window as u64)?;
            Box::new(ReadFn(move |output: &mut [u8]| {
                let n = decoder.read(output)?;
                if n == 0 && !output.is_empty() && !decoder.get_mut().fill_buf()?.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing compressed data in Arch package",
                    ));
                }
                Ok(n)
            }))
        }
        _ => Box::new(input),
    })
}

struct ReadFn<F>(F);

impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for ReadFn<F> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        (self.0)(output)
    }
}

/// A decoded tar member; `raw_path` retains the exact effective tar pathname.
pub(super) struct Member<'a> {
    pub path: &'a Path,
    pub raw_path: &'a [u8],
    pub kind: EntryType,
    pub link: Option<&'a [u8]>,
    pub size: u64,
}

pub(super) fn binary_members(
    input: impl Read,
    expected_md5: Option<&[u8]>,
    progress: impl FnMut() -> Result<()>,
    visit: impl FnMut(Member<'_>) -> Result<()>,
) -> Result<PackageInfo> {
    read_binary(open_archive(input)?, expected_md5, progress, visit)
}

pub(super) fn output_binary(
    file: &mut std::fs::File,
    name: &str,
    progress: impl FnMut() -> Result<()>,
) -> Result<PackageInfo> {
    file.rewind()?;
    read_binary(
        decode(
            file,
            name.rsplit_once('.').map(|(_, extension)| extension),
            WINDOW,
        )?,
        None,
        progress,
        |_| Ok(()),
    )
}

fn read_binary(
    input: impl Read,
    expected_md5: Option<&[u8]>,
    progress: impl FnMut() -> Result<()>,
    mut visit: impl FnMut(Member<'_>) -> Result<()>,
) -> Result<PackageInfo> {
    let mut info = None;
    walk(input, progress, |member, data| {
        if member.path == Path::new(".PKGINFO") {
            ensure!(info.is_none(), "duplicate .PKGINFO");
            let text = declaration(&member, data)?;
            if let Some(expected) = expected_md5 {
                ensure!(
                    Md5::digest(text.as_bytes()).as_slice() == expected,
                    "Arch .PKGINFO MD5 does not match dependency metadata"
                );
            }
            info = Some(parse_pkginfo(&text)?);
        }
        ensure!(
            !(member.path.file_name() == Some(OsStr::new(".SRCINFO"))
                && member.path.components().count() <= 2),
            "source declaration in Arch binary package"
        );
        visit(member)
    })?;
    info.context("missing .PKGINFO")
}

pub(super) fn output_source(
    file: &mut std::fs::File,
    name: &str,
    progress: impl FnMut() -> Result<()>,
) -> Result<SourceInfo> {
    file.rewind()?;
    read_source(
        decode(
            file,
            name.rsplit_once('.').map(|(_, extension)| extension),
            WINDOW,
        )?,
        progress,
    )
}

fn read_source(input: impl Read, progress: impl FnMut() -> Result<()>) -> Result<SourceInfo> {
    let mut base = None::<String>;
    let mut paths = BTreeSet::new();
    let mut path_bytes = 0;
    let mut direct_files = BTreeSet::new();
    let mut info = None;
    walk(input, progress, |member, data| {
        ensure!(
            member.kind.is_file() || member.kind.is_dir(),
            "non-regular entry in Arch source archive: {:?}",
            member.path
        );
        let mut parts = member.path.components();
        let root = parts
            .next()
            .and_then(|part| part.as_os_str().to_str())
            .filter(|name| package_name(name))
            .context("invalid Arch source archive directory")?;
        let base = base.get_or_insert_with(|| root.to_owned());
        ensure!(
            base.as_str() == root,
            "Arch source archive has multiple roots"
        );
        path_bytes += member.raw_path.len();
        ensure!(
            path_bytes <= 16 * 1024 * 1024,
            "oversized Arch source path inventory"
        );
        ensure!(
            paths.insert(member.path.to_owned()),
            "duplicate Arch source archive entry: {:?}",
            member.path
        );
        let Some(next) = parts.next() else {
            ensure!(
                member.kind.is_dir(),
                "Arch source archive root is not a directory"
            );
            return Ok(());
        };
        let leaf = next.as_os_str();
        if leaf == OsStr::new(".SRCINFO") || leaf == OsStr::new("PKGBUILD") {
            ensure!(
                member.kind.is_file()
                    && member.size > 0
                    && member.link.is_none()
                    && parts.next().is_none(),
                "invalid Arch source archive declaration: {:?}",
                member.path
            );
        }
        if leaf == OsStr::new(".SRCINFO") {
            info = Some(parse_srcinfo(&declaration(&member, data)?)?);
        }
        ensure!(
            member.path.file_name() != Some(OsStr::new(".PKGINFO")),
            "binary declaration in Arch source archive"
        );
        if member.kind.is_file()
            && member.path.components().count() == 2
            && let Some(leaf) = leaf.to_str()
        {
            direct_files.insert(leaf.to_owned());
        }
        Ok(())
    })?;
    let info = info.context("missing .SRCINFO")?;
    ensure!(
        base.as_deref() == Some(info.base.as_str()),
        "Arch source directory disagrees with pkgbase"
    );
    ensure!(
        direct_files.contains("PKGBUILD"),
        "missing PKGBUILD in Arch source archive"
    );
    for name in &info.sources {
        ensure!(
            direct_files.contains(name),
            "Arch source archive omits declared file {name}"
        );
    }
    Ok(info)
}

#[derive(Debug, Default)]
pub(super) struct SourceInfo {
    pub base: String,
    pub version: String,
    pub arches: Vec<String>,
    pub packages: Vec<DeclaredPackage>,
    pub sources: BTreeSet<String>,
}

#[derive(Debug)]
pub(super) struct DeclaredPackage {
    pub name: String,
    pub arches: Vec<String>,
}

impl SourceInfo {
    pub(super) fn output_arch<'a>(
        &'a self,
        package: Option<&'a DeclaredPackage>,
        target: &'a str,
    ) -> Result<&'a str> {
        let arches = package
            .filter(|package| !package.arches.is_empty())
            .map_or(&self.arches, |package| &package.arches);
        if arches.len() == 1 && arches[0] == "any" {
            return Ok("any");
        }
        ensure!(
            arches.iter().any(|arch| arch == target),
            "Arch package {} is not declared for architecture {target}",
            package.map_or(self.base.as_str(), |package| package.name.as_str())
        );
        Ok(target)
    }
}

pub(super) fn parse_srcinfo(contents: &str) -> Result<SourceInfo> {
    let mut info = SourceInfo::default();
    let mut unique = BTreeSet::new();
    let mut version_fields = BTreeMap::new();
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').context("invalid .SRCINFO field")?;
        let (key, value) = (key.trim(), value.trim());
        ensure!(
            !key.is_empty()
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && value.bytes().all(|b| !b.is_ascii_control()),
            "invalid .SRCINFO field"
        );
        ensure!(
            key == "pkgbase" || !info.base.is_empty(),
            ".SRCINFO must start with pkgbase"
        );
        match key {
            "pkgbase" => {
                ensure!(
                    info.base.is_empty() && package_name(value),
                    "invalid or repeated .SRCINFO pkgbase"
                );
                info.base = value.to_owned();
            }
            "pkgname" => {
                ensure!(
                    package_name(value) && unique.insert(value),
                    "invalid or repeated .SRCINFO pkgname"
                );
                info.packages.push(DeclaredPackage {
                    name: value.to_owned(),
                    arches: Vec::new(),
                });
            }
            "pkgver" | "pkgrel" | "epoch" => {
                ensure!(
                    info.packages.is_empty() && version_fields.insert(key, value).is_none(),
                    "misplaced or repeated .SRCINFO {key}"
                );
            }
            "arch" => {
                let arches = info
                    .packages
                    .last_mut()
                    .map_or(&mut info.arches, |package| &mut package.arches);
                ensure!(
                    !value.is_empty()
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        && !arches.iter().any(|arch| arch == value),
                    "invalid or repeated .SRCINFO architecture"
                );
                arches.push(value.to_owned());
            }
            "install" | "changelog" => {
                info.sources.insert(local_name(value)?.to_owned());
            }
            key if key == "source" || key.starts_with("source_") => {
                info.sources.insert(source_name(value)?.to_owned());
            }
            _ => {}
        }
    }
    ensure!(!info.packages.is_empty(), "empty .SRCINFO package list");
    for arches in std::iter::once(&info.arches).chain(info.packages.iter().map(|p| &p.arches)) {
        ensure!(
            arches.len() <= 1 || !arches.iter().any(|arch| arch == "any"),
            "mixed any and target architectures in .SRCINFO"
        );
    }
    let ver = version_fields
        .get("pkgver")
        .context("missing .SRCINFO pkgver")?;
    let rel = version_fields
        .get("pkgrel")
        .context("missing .SRCINFO pkgrel")?;
    let epoch = version_fields.get("epoch").copied().unwrap_or("0");
    ensure!(
        !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()),
        "invalid .SRCINFO epoch"
    );
    info.version = if epoch.bytes().any(|b| b != b'0') {
        format!("{epoch}:{ver}-{rel}")
    } else {
        format!("{ver}-{rel}")
    };
    ensure!(
        version_parts(&info.version).is_some(),
        "invalid .SRCINFO version"
    );
    Ok(info)
}

fn source_name(value: &str) -> Result<&str> {
    let (name, location) = value.split_once("::").map_or(
        (value.rsplit('/').next().unwrap_or(value), value),
        |(name, location)| (name, location),
    );
    let protocol = location
        .split_once("://")
        .or_else(|| location.split_once("+lp:"))
        .map(|(scheme, _)| scheme.split('+').next().unwrap_or(scheme));
    ensure!(
        !location.is_empty()
            && !location.starts_with("lp:")
            && !matches!(protocol, Some("bzr" | "fossil" | "git" | "hg" | "svn")),
        "Arch VCS sources must be supplied as regular source archives"
    );
    local_name(name)
}

fn local_name(value: &str) -> Result<&str> {
    ensure!(
        !matches!(value, "" | "." | "..")
            && !value
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\')),
        "invalid Arch source filename: {value:?}"
    );
    Ok(value)
}

fn declaration(member: &Member<'_>, data: &mut dyn Read) -> Result<String> {
    ensure!(
        member.kind.is_file() && member.link.is_none(),
        "non-regular Arch declaration: {:?}",
        member.path
    );
    ensure!(
        member.size <= MAX_METADATA,
        "oversized Arch declaration: {:?}",
        member.path
    );
    let mut text = String::with_capacity(usize::try_from(member.size)?);
    ensure!(
        data.read_to_string(&mut text)? as u64 == member.size,
        "truncated Arch declaration: {:?}",
        member.path
    );
    Ok(text)
}

#[derive(Default)]
struct Extensions {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    local: bool,
}

impl Extensions {
    fn pax(&mut self, mut body: &[u8], global: bool) -> Result<()> {
        ensure!(
            global || !std::mem::replace(&mut self.local, true),
            "duplicate local PAX header"
        );
        while !body.is_empty() {
            let space = body
                .iter()
                .position(|&b| b == b' ')
                .context("missing PAX length")?;
            let len = usize::try_from(decimal(&body[..space])?)?;
            ensure!(len > space + 1 && len <= body.len(), "invalid PAX length");
            let record = body[space + 1..len]
                .strip_suffix(b"\n")
                .context("unterminated PAX record")?;
            body = &body[len..];
            let split = record
                .iter()
                .position(|&b| b == b'=')
                .context("invalid PAX record")?;
            let (key, value) = (&record[..split], &record[split + 1..]);
            ensure!(!key.is_empty(), "empty PAX key");
            ensure!(
                !key.starts_with(b"GNU.sparse")
                    && !matches!(
                        key,
                        b"SCHILY.realsize" | b"SCHILY.filetype" | b"SUN.holesdata"
                    )
                    && !(key == b"hdrcharset" && value == b"BINARY"),
                "unsupported Arch PAX path or type extension"
            );
            match key {
                b"path" | b"linkpath" | b"size" if global => bail!("global PAX path, link or size"),
                b"path" => once(&mut self.path, value.to_vec())?,
                b"linkpath" => once(&mut self.link, value.to_vec())?,
                b"size" => once(&mut self.size, decimal(value)?)?,
                _ => {}
            }
        }
        Ok(())
    }
}

fn decimal(bytes: &[u8]) -> Result<u64> {
    ensure!(
        !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit),
        "invalid PAX number"
    );
    Ok(std::str::from_utf8(bytes)?.parse()?)
}

fn once<T>(field: &mut Option<T>, value: T) -> Result<()> {
    ensure!(
        field.replace(value).is_none(),
        "duplicate tar extension field"
    );
    Ok(())
}

fn walk(
    input: impl Read,
    mut progress: impl FnMut() -> Result<()>,
    mut visit: impl FnMut(Member<'_>, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut input = input.take(MAX_EXPANDED);
    let mut extensions = Extensions::default();
    let mut block = [0; 512];
    let mut buffer = [0; 32 * 1024];
    let mut bytes_since_progress = 0;
    for _ in 0..MAX_MEMBERS {
        progress()?;
        input.read_exact(&mut block)?;
        if block == [0; 512] {
            ensure!(
                !extensions.local
                    && extensions.path.is_none()
                    && extensions.link.is_none()
                    && extensions.size.is_none(),
                "unattached Arch tar extension"
            );
            input.read_exact(&mut block)?;
            ensure!(block == [0; 512], "invalid Arch tar end marker");
            // Reach decoder EOF (which validates compression framing), but
            // refuse concatenated archives and overlarge trailing padding.
            let mut tail = (&mut input).take(MAX_METADATA + 1);
            loop {
                let n = tail.read(&mut buffer)?;
                if n == 0 {
                    ensure!(input.limit() > 0, "Arch archive exceeds decoded size limit");
                    return Ok(());
                }
                ensure!(
                    tail.limit() != 0 && buffer[..n].iter().all(|&b| b == 0),
                    "invalid data after Arch tar end"
                );
            }
        }
        let header = Header::from_byte_slice(&block);
        let checksum = block[..148]
            .iter()
            .chain(&block[156..])
            .map(|&b| u32::from(b))
            .sum::<u32>()
            + 8 * u32::from(b' ');
        ensure!(header.cksum()? == checksum, "Arch tar checksum mismatch");
        let kind = header.entry_type();
        let header_size = header.entry_size()?;
        let size = match kind {
            EntryType::GNULongName
            | EntryType::GNULongLink
            | EntryType::XHeader
            | EntryType::XGlobalHeader => {
                ensure!(header_size <= MAX_METADATA, "oversized Arch tar extension");
                let mut bytes = vec![0; usize::try_from(header_size)?];
                input.read_exact(&mut bytes)?;
                match kind {
                    EntryType::GNULongName | EntryType::GNULongLink => {
                        ensure!(bytes.pop() == Some(0), "unterminated GNU tar extension");
                        let field = if kind == EntryType::GNULongName {
                            &mut extensions.path
                        } else {
                            &mut extensions.link
                        };
                        once(field, bytes)?;
                    }
                    _ => extensions.pax(&bytes, kind == EntryType::XGlobalHeader)?,
                }
                header_size
            }
            _ => {
                ensure!(
                    kind != EntryType::GNUSparse,
                    "unsupported sparse tar member"
                );
                let extensions = std::mem::take(&mut extensions);
                let size = extensions.size.unwrap_or(header_size);
                ensure!(
                    !(kind.is_dir() || kind.is_symlink() || kind.is_hard_link()) || size == 0,
                    "unexpected body for Arch tar directory or link"
                );
                let header_path = header.path_bytes();
                let raw_path = extensions.path.as_deref().unwrap_or(&header_path);
                let path = member_path(raw_path, kind)?;
                let header_link = header.link_name_bytes();
                let link = extensions.link.as_deref().or(header_link.as_deref());
                let mut data = (&mut input).take(size);
                visit(
                    Member {
                        path,
                        raw_path,
                        kind,
                        link,
                        size,
                    },
                    &mut data,
                )?;
                while data.limit() != 0 {
                    let len = usize::try_from(data.limit().min(buffer.len() as u64))?;
                    data.read_exact(&mut buffer[..len])?;
                    bytes_since_progress += len as u64;
                    if bytes_since_progress >= PROGRESS_BYTES {
                        progress()?;
                        bytes_since_progress = 0;
                    }
                }
                size
            }
        };
        let padding = (size.wrapping_neg() & 511) as usize;
        input.read_exact(&mut buffer[..padding])?;
        ensure!(
            buffer[..padding].iter().all(|&b| b == 0),
            "invalid Arch tar padding"
        );
    }
    bail!("too many Arch archive members")
}

fn member_path(path: &[u8], kind: EntryType) -> Result<&Path> {
    let normalized = path.strip_prefix(b"./").unwrap_or(path);
    let normalized = if kind.is_dir() {
        normalized.strip_suffix(b"/").unwrap_or(normalized)
    } else {
        normalized
    };
    ensure!(
        !normalized.is_empty()
            && normalized.len() <= 4096
            && !normalized.contains(&0)
            && !normalized
                .split(|&b| b == b'/')
                .any(|part| part.len() > 255 || matches!(part, b"" | b"." | b"..")),
        "invalid Arch tar pathname"
    );
    Ok(Path::new(OsStr::from_bytes(normalized)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRCINFO: &[u8] = b"\
pkgbase = family
 pkgver = 1
 pkgrel = 2
 arch = any
 source = upstream.txt::https://example.invalid/elsewhere

pkgname = one
pkgname = two
";
    const PKGINFO: &[u8] = b"pkgname = one\npkgbase = family\npkgver = 1-2\narch = any\n";

    fn archive(entries: &[(EntryType, &str, &[u8])]) -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        for &(kind, path, contents) in entries {
            let mut header = Header::new_ustar();
            header.set_mode(0o644);
            header.set_entry_type(kind);
            header.set_size(contents.len() as u64);
            if kind.is_hard_link() || kind.is_symlink() {
                header.set_link_name("target")?;
            }
            archive.append_data(&mut header, path, contents)?;
        }
        Ok(archive.into_inner()?)
    }

    #[test]
    fn source_requires_all_files_named_by_declarations() -> Result<()> {
        let file = EntryType::Regular;
        let entries = [
            (file, "family/PKGBUILD", b"pkgname=(one two)".as_slice()),
            (file, "family/.SRCINFO", SRCINFO),
            (file, "family/upstream.txt", b"upstream".as_slice()),
        ];
        let bytes = archive(&entries)?;
        let info = read_source(bytes.as_slice(), || Ok(()))?;
        assert!(
            info.packages
                .iter()
                .map(|p| p.name.as_str())
                .eq(["one", "two"])
        );

        let bytes = archive(&entries[..2])?;
        let error = read_source(bytes.as_slice(), || Ok(())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("omits declared file upstream.txt")
        );
        Ok(())
    }

    #[test]
    fn malformed_source_sections_cannot_override_package_identity() {
        let valid = std::str::from_utf8(SRCINFO).unwrap();
        for field in [
            "pkgver = 2",
            "pkgbase = other",
            "pkgname = one",
            "arch = any\n arch = x86_64",
        ] {
            assert!(
                parse_srcinfo(&format!("{valid}{field}\n")).is_err(),
                "accepted misplaced or invalid field {field}"
            );
        }
    }

    #[test]
    fn archive_declarations_cannot_be_links_special_or_cross_format() -> Result<()> {
        let file = EntryType::Regular;
        for linked in [EntryType::Symlink, EntryType::Link, EntryType::Fifo] {
            let source = archive(&[
                (file, "family/PKGBUILD", b"pkgname=(one two)"),
                (linked, "family/.SRCINFO", b""),
            ])?;
            assert!(read_source(source.as_slice(), || Ok(())).is_err());
            let binary = archive(&[(linked, ".PKGINFO", b"")])?;
            assert!(binary_members(binary.as_slice(), None, || Ok(()), |_| Ok(())).is_err());
        }
        let binary = archive(&[
            (file, ".PKGINFO", PKGINFO),
            (file, "family/.SRCINFO", SRCINFO),
        ])?;
        assert!(binary_members(binary.as_slice(), None, || Ok(()), |_| Ok(())).is_err());
        let source = archive(&[
            (file, "family/PKGBUILD", b"pkgname=(one two)"),
            (file, "elsewhere/.SRCINFO", SRCINFO),
        ])?;
        assert!(read_source(source.as_slice(), || Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn pax_cannot_shadow_an_existing_declaration() -> Result<()> {
        let binary = archive(&[
            (EntryType::Regular, ".PKGINFO", PKGINFO),
            (EntryType::XHeader, "pax", b"17 path=.PKGINFO\n"),
            (EntryType::Regular, "elsewhere", PKGINFO),
        ])?;
        let error = binary_members(binary.as_slice(), None, || Ok(()), |_| Ok(())).unwrap_err();
        assert!(
            error.to_string().contains("duplicate .PKGINFO"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn accepts_literal_backslashes_in_systemd_unit_names() -> Result<()> {
        let name = r"usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice";
        let binary = archive(&[
            (EntryType::Regular, ".PKGINFO", PKGINFO),
            (EntryType::Regular, name, b"[Slice]\n"),
        ])?;
        let mut seen = false;
        binary_members(
            binary.as_slice(),
            None,
            || Ok(()),
            |member| {
                seen |= member.path == Path::new(name);
                Ok(())
            },
        )?;
        assert!(seen, "systemd's escaped name must be preserved verbatim");
        Ok(())
    }
}
