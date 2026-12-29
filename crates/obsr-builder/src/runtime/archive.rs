// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded package extraction into a private Linux directory.
//!
//! Hardlinks must name regular files. Directory symlinks may alias paths inside the
//! root, but a package cannot replace an existing directory with a non-directory.
//! Absolute symlink targets are rooted in the package tree; relative targets may use
//! leading `..` components, but not `..` after a named component.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use tar::{EntryType, Header};

const MAX_PATH: usize = 4095;
const MAX_COMPONENT: usize = 255;
const MAX_SYMLINKS: usize = 40;
const MAX_PAX: u64 = 64 * 1024;
const MAX_TAIL: usize = 64 * 1024;
const CPIO_BLOCK_SIZE: u64 = 512;
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Remaining extraction allowance; it can be shared across multiple packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Expanded member bodies, including link and extension bodies stored as data.
    pub bytes: u64,
    /// Member records, extension records, and additional directories created implicitly.
    pub files: u32,
}

impl ArchiveLimits {
    fn member(&mut self, bytes: u64) -> io::Result<()> {
        self.files = self
            .files
            .checked_sub(1)
            .ok_or_else(|| invalid("archive file limit exceeded"))?;
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or_else(|| invalid("archive expanded byte limit exceeded"))?;
        Ok(())
    }
}

/// Extracts a newc or CRC cpio archive using a fresh quota.
///
/// # Errors
/// See [`extract_cpio_with_quota`].
pub fn extract_cpio(input: impl Read, root: &File, mut limits: ArchiveLimits) -> io::Result<()> {
    extract_cpio_with_quota(input, root, &mut limits)
}

/// Extracts a newc or CRC cpio archive, charging the caller's remaining quota.
///
/// The directory must be private and exclusively controlled by the extractor across calls.
/// It may contain files from earlier successful calls. The caller must discard the tree on
/// failure; extraction does not roll back changes.
///
/// # Errors
/// Returns an error for malformed, unsupported, or over-quota input or failed I/O.
pub fn extract_cpio_with_quota(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
) -> io::Result<()> {
    extract_cpio_preserving_mounts(input, root, remaining, &[])
}

pub(super) fn extract_cpio_preserving_mounts(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
) -> io::Result<()> {
    extract_cpio_payload(input, root, remaining, mount_dirs, CpioMode::Package)
}

/// Extracts an OBS source archive, permitting GNU cpio's optional block count.
/// As with package extraction, discard the private tree on failure.
pub(super) fn extract_obscpio(
    input: impl Read,
    root: &File,
    quota: &mut ArchiveLimits,
) -> io::Result<()> {
    extract_cpio_payload(input, root, quota, &[], CpioMode::Obs)
}

/// Checks an OBS source archive, recording only filesystem topology in a private staging tree.
/// Reuse the tree across archives to detect path collisions; discard it on failure.
pub(super) fn validate_obscpio(
    input: impl Read,
    root: &File,
    quota: &mut ArchiveLimits,
) -> io::Result<()> {
    extract_cpio_payload(input, root, quota, &[], CpioMode::ObsPreflight)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CpioMode {
    Package,
    Obs,
    ObsPreflight,
}

impl CpioMode {
    fn layout(self) -> ArchiveLayout {
        match self {
            Self::Package => ArchiveLayout::Package,
            Self::Obs | Self::ObsPreflight => ArchiveLayout::ObsSource,
        }
    }

    fn file(
        self,
        parent: &OwnedFd,
        name: &OsStr,
        mode: u32,
        size: u64,
        input: &mut impl Read,
    ) -> io::Result<()> {
        if self == Self::ObsPreflight {
            file(parent, name, mode, 0, &mut io::empty(), self.layout())?;
            copy_member(input, &mut io::sink(), size)
        } else {
            file(parent, name, mode, size, input, self.layout())
        }
    }
}

fn extract_cpio_payload(
    mut input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
    mode: CpioMode,
) -> io::Result<()> {
    let layout = mode.layout();
    let mut tree = Tree::new(root, remaining, &[], layout);
    let mut groups = HashMap::<[u32; 3], CpioGroup>::new();
    let mut wire_size = (mode != CpioMode::Package).then_some(0_u64);
    loop {
        let header = CpioHeader::read(&mut input)?;
        let mut name = [0; MAX_PATH + 1];
        let name = &mut name[..header.name_size];
        input.read_exact(name)?;
        let name = name
            .strip_suffix(b"\0")
            .ok_or_else(|| invalid("unterminated newc name"))?;
        let header_size = (110 + header.name_size) as u64;
        padding(&mut input, header_size, 4)?;
        if let Some(size) = &mut wire_size {
            *size = size
                .checked_add(header_size.next_multiple_of(4) + header.size.next_multiple_of(4))
                .ok_or_else(|| invalid("oversized newc archive"))?;
        }
        if name == b"TRAILER!!!" {
            if header.size != 0 || header.checksum.unwrap_or(0) != 0 {
                return Err(invalid("invalid newc trailer"));
            }
            break;
        }
        tree.remaining.member(header.size)?;
        if header.links == 0 {
            return Err(invalid("invalid newc link count"));
        }
        let path = member_path(name)?;
        let mounted = mount_dirs.iter().any(|mount| path == Path::new(mount));
        if header.mode & 0o170000 == 0o040000 {
            if header.size != 0 || header.checksum.unwrap_or(0) != 0 {
                return Err(invalid("invalid newc directory body"));
            }
            if mounted {
                // The runtime has already verified this mount and owns its metadata.
                tree.record(&path)?;
            } else {
                tree.directory(&path, header.mode)?;
            }
            continue;
        }
        if mounted {
            return Err(invalid("archive cannot replace a runtime mount"));
        }
        let (parent, path) = tree.reserve(&path)?;
        let mut data = CpioData {
            input: &mut input,
            checksum: header.checksum.map(|_| 0),
        };
        match header.mode & 0o170000 {
            0o100000 if header.links == 1 => {
                mode.file(&parent, leaf(&path)?, header.mode, header.size, &mut data)?;
            }
            0o100000 => {
                let group = groups.entry(header.identity).or_insert_with(|| CpioGroup {
                    mode: header.mode,
                    links: header.links,
                    body: None,
                    empty: Vec::new(),
                });
                if group.mode != header.mode
                    || group.links != header.links
                    || group.empty.len() + usize::from(group.body.is_some())
                        >= header.links as usize
                {
                    return Err(invalid("inconsistent newc hardlink group"));
                }
                if header.size == 0 {
                    group.empty.push(path);
                } else {
                    if group.body.is_some() {
                        return Err(invalid("multiple bodies in newc hardlink group"));
                    }
                    mode.file(&parent, leaf(&path)?, header.mode, header.size, &mut data)?;
                    group.body = Some(path);
                }
            }
            0o120000 => {
                let mut target = [0; MAX_PATH];
                let size = bounded_size(header.size, MAX_PATH as u64)?;
                data.read_exact(&mut target[..size])?;
                symlink(&parent, &path, &target[..size], layout)?;
            }
            _ => return Err(invalid("unsupported newc member type")),
        }
        if data.checksum != header.checksum {
            return Err(invalid("newc checksum mismatch"));
        }
        padding(&mut input, header.size, 4)?;
    }
    archive_tail(&mut input, wire_size)?;
    for mut group in groups.into_values() {
        let source = if let Some(source) = group.body {
            source
        } else if let Some(source) = group.empty.pop() {
            let (parent, name) = open_parent(root, &source)?;
            file(&parent, name, group.mode, 0, &mut io::empty(), layout)?;
            source
        } else {
            continue;
        };
        for destination in group.empty {
            hardlink(root, &source, &destination, layout)?;
        }
    }
    Ok(())
}

/// Extracts a tar archive using a fresh quota.
///
/// # Errors
/// See [`extract_tar_with_quota`].
pub fn extract_tar(input: impl Read, root: &File, mut limits: ArchiveLimits) -> io::Result<()> {
    extract_tar_with_quota(input, root, &mut limits)
}

/// Extracts a tar archive, charging the caller's remaining quota.
///
/// The directory must be private and exclusively controlled by the extractor across calls.
/// It may contain files from earlier successful calls. The caller must discard the tree on
/// failure; extraction does not roll back changes.
///
/// # Errors
/// Returns an error for malformed, unsupported, or over-quota input or failed I/O.
pub fn extract_tar_with_quota(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
) -> io::Result<()> {
    extract_tar_preserving_mounts(input, root, remaining, &[])
}

pub(super) fn extract_tar_preserving_mounts(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
) -> io::Result<()> {
    extract_tar_payload(input, root, remaining, mount_dirs, false)
}

pub(super) fn extract_arch_tar(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
) -> io::Result<()> {
    extract_tar_payload(input, root, remaining, mount_dirs, true)
}

fn extract_tar_payload(
    input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
    arch: bool,
) -> io::Result<()> {
    let layout = ArchiveLayout::Package;
    let mut tree = Tree::new(root, remaining, mount_dirs, layout);
    let mut tar = TarReader::new(input, TarFormat::Standard);
    let mut links = Vec::new();
    while let Some(member) = tar.next(tree.remaining)? {
        let TarMember {
            kind,
            path,
            size,
            mode,
            link,
        } = member;
        if arch && arch_metadata(&path) {
            if !kind.is_file() {
                return Err(invalid("Arch metadata must be a regular file"));
            }
            tree.record(&path)?;
            tar.skip(size)?;
        } else if mount_dirs.iter().any(|mount| path == Path::new(mount)) && kind.is_dir() {
            empty_body(size)?;
            tree.record(&path)?;
        } else if under_mount(&path, mount_dirs) {
            return Err(invalid("archive cannot write to a runtime mount"));
        } else {
            match kind {
                EntryType::Directory => {
                    empty_body(size)?;
                    tree.directory(&path, mode?)?;
                }
                EntryType::Regular | EntryType::Continuous => {
                    let (parent, path) = tree.reserve(&path)?;
                    file(&parent, leaf(&path)?, mode?, size, &mut tar.input, layout)?;
                }
                EntryType::Symlink | EntryType::Link => {
                    empty_body(size)?;
                    let target = link
                        .as_deref()
                        .ok_or_else(|| invalid("missing tar link target"))?;
                    let (parent, path) = tree.reserve(&path)?;
                    if kind.is_symlink() {
                        symlink(&parent, &path, target, layout)?;
                    } else {
                        let target = member_path(target)?;
                        if under_mount(&target, mount_dirs) || (arch && arch_metadata(&target)) {
                            return Err(invalid("archive cannot hardlink to a reserved path"));
                        }
                        links.push((path, target));
                    }
                }
                _ => return Err(invalid("unsupported tar member type")),
            }
        }
    }
    tree.tar_links(links)
}

#[derive(PartialEq, Eq)]
pub(crate) enum TarFormat {
    Standard,
    ApkData,
    ApkSegment,
}

pub(super) struct TarReader<R> {
    pub(super) input: R,
    format: TarFormat,
    extensions: TarExtensions,
    preceding_size: u64,
    strict_paths: bool,
}

pub(super) struct TarMember {
    pub(super) kind: EntryType,
    pub(super) path: PathBuf,
    pub(super) size: u64,
    mode: io::Result<u32>,
    link: Option<Vec<u8>>,
}

impl TarMember {
    fn link(&self) -> io::Result<&[u8]> {
        self.link
            .as_deref()
            .ok_or_else(|| invalid("missing tar link target"))
    }
}

impl<R: Read> TarReader<R> {
    pub(super) fn new(input: R, format: TarFormat) -> Self {
        Self {
            input,
            format,
            extensions: TarExtensions::default(),
            preceding_size: 0,
            strict_paths: false,
        }
    }

    pub(super) fn skip(&mut self, size: u64) -> io::Result<()> {
        if io::copy(&mut (&mut self.input).take(size), &mut io::sink())? != size {
            return Err(invalid("truncated tar member"));
        }
        Ok(())
    }

    pub(super) fn next(&mut self, remaining: &mut ArchiveLimits) -> io::Result<Option<TarMember>> {
        padding(&mut self.input, self.preceding_size, 512)?;
        let mut block = [0; 512];
        loop {
            // APK signature and control segments end at a record boundary but
            // have no tar EOF marker. Read one byte first to distinguish a
            // clean gzip EOF from an incomplete header.
            if self.format == TarFormat::ApkSegment {
                loop {
                    match self.input.read(&mut block[..1]) {
                        Ok(0) => {
                            if !self.extensions.is_empty() {
                                return Err(invalid("tar extension without a member"));
                            }
                            return Ok(None);
                        }
                        Ok(_) => break,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
                self.input.read_exact(&mut block[1..])?;
            } else {
                self.input.read_exact(&mut block)?;
            }
            if block == [0; 512] {
                if self.format == TarFormat::ApkSegment || !self.extensions.is_empty() {
                    return Err(invalid("unexpected tar end marker"));
                }
                self.input.read_exact(&mut block)?;
                if block != [0; 512] {
                    return Err(invalid("invalid tar end marker"));
                }
                let padding = tail(&mut self.input)?;
                if self.format == TarFormat::ApkData && !padding.is_multiple_of(512) {
                    return Err(invalid("incomplete APK tar padding record"));
                }
                return Ok(None);
            }
            let header = Header::from_byte_slice(&block);
            let checksum: u32 = block[..148]
                .iter()
                .chain(&block[156..])
                .map(|&b| u32::from(b))
                .sum::<u32>()
                + 8 * u32::from(b' ');
            if header.cksum()? != checksum {
                return Err(invalid("tar checksum mismatch"));
            }
            let mut kind = header.entry_type();
            let header_size = header.entry_size()?;
            if self.format != TarFormat::Standard
                && (header.as_ustar().is_none()
                    || block[0] == 0
                    || !matches!(block[156], b'0' | b'1' | b'2' | b'5' | b'7' | b'x')
                    || header_size > u64::from(u32::MAX)
                    || !apk_octal(&block[100..108])
                    || !apk_octal(&block[108..116])
                    || !apk_octal(&block[116..124])
                    || !apk_octal(&block[124..136])
                    || !apk_octal(&block[136..148])
                    || !apk_octal(&block[329..337])
                    || !apk_octal(&block[337..345]))
            {
                return Err(invalid("unsupported APK tar header"));
            }
            match kind {
                EntryType::GNULongName | EntryType::GNULongLink => {
                    remaining.member(header_size)?;
                    let mut body = vec![0; bounded_size(header_size, MAX_PATH as u64 + 1)?];
                    self.input.read_exact(&mut body)?;
                    if body.pop() != Some(0) {
                        return Err(invalid("unterminated GNU tar extension"));
                    }
                    let field = if kind == EntryType::GNULongName {
                        &mut self.extensions.path
                    } else {
                        &mut self.extensions.link
                    };
                    set_once(field, body)?;
                }
                EntryType::XHeader | EntryType::XGlobalHeader => {
                    remaining.member(header_size)?;
                    let mut body = vec![0; bounded_size(header_size, MAX_PAX)?];
                    self.input.read_exact(&mut body)?;
                    self.extensions
                        .pax(&body, kind == EntryType::XGlobalHeader)?;
                    // apk-tools 2.14 ignores PAX size. Don't let a validator
                    // and apk disagree about where the next header starts.
                    if self.format != TarFormat::Standard && self.extensions.size.is_some() {
                        return Err(invalid("PAX size is not supported in APKs"));
                    }
                }
                _ => {
                    let current = std::mem::take(&mut self.extensions);
                    let size = current.size.unwrap_or(header_size);
                    remaining.member(size)?;
                    let header_name = header.path_bytes();
                    let name = current.path.as_deref().unwrap_or(&header_name);
                    if kind.is_file() && name.ends_with(b"/") {
                        if self.format != TarFormat::Standard {
                            return Err(invalid("APK regular file has a trailing slash"));
                        }
                        kind = EntryType::Directory;
                    }
                    let path = member_path(name)?;
                    if self.format == TarFormat::ApkSegment && path.as_os_str().as_bytes() != name {
                        return Err(invalid("non-canonical APK control path"));
                    }
                    if self.strict_paths {
                        let canonical = root_path(&path).as_os_str().as_bytes();
                        let name = if kind.is_dir() {
                            name.strip_suffix(b"/").unwrap_or(name)
                        } else {
                            name
                        };
                        let name = name.strip_prefix(b"./").unwrap_or(name);
                        if name != canonical || (canonical == b"." && !kind.is_dir()) {
                            return Err(invalid("unsafe package tar path"));
                        }
                    }
                    self.preceding_size = size;
                    return Ok(Some(TarMember {
                        kind,
                        path,
                        size,
                        mode: header.mode(),
                        link: if matches!(kind, EntryType::Link | EntryType::Symlink) {
                            current
                                .link
                                .or_else(|| header.link_name_bytes().map(Cow::into_owned))
                        } else {
                            None
                        },
                    }));
                }
            }
            padding(&mut self.input, header_size, 512)?;
        }
    }
}

/// Visits members of a native package tar without interpreting links or writing files.
pub(crate) fn visit_tar(
    input: impl Read,
    format: TarFormat,
    remaining: &mut ArchiveLimits,
    mut visit: impl FnMut(&[u8], u64, u32, &mut dyn Read) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut tar = TarReader::new(input, format);
    tar.strict_paths = true;
    while let Some(member) = tar.next(remaining)? {
        let file_type = match member.kind {
            EntryType::Regular | EntryType::Continuous => libc::S_IFREG,
            EntryType::Directory => libc::S_IFDIR,
            EntryType::Symlink => libc::S_IFLNK,
            EntryType::Char => libc::S_IFCHR,
            EntryType::Block => libc::S_IFBLK,
            EntryType::Fifo => libc::S_IFIFO,
            // A tar hardlink has no independent body or file type.
            EntryType::Link => 0,
            _ => return Err(invalid("unsupported package tar member type").into()),
        };
        if file_type != libc::S_IFREG {
            empty_body(member.size)?;
        }
        let mode = file_type | (member.mode? & 0o7777);
        let mut data = (&mut tar.input).take(member.size);
        visit(
            root_path(&member.path).as_os_str().as_bytes(),
            member.size,
            mode,
            &mut data,
        )?;
        if data.limit() != 0 {
            io::copy(&mut data, &mut io::sink())?;
        }
        if data.limit() != 0 {
            return Err(invalid("truncated tar member").into());
        }
    }
    Ok(())
}

/// Counts every decoded byte, including headers, padding and extension records.
pub(crate) struct Expanded<'a, R> {
    pub(crate) input: R,
    pub(crate) remaining: &'a mut u64,
}

impl<R: Read> Read for Expanded<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = self.remaining.saturating_add(1).min(buffer.len() as u64) as usize;
        let n = self.input.read(&mut buffer[..limit])?;
        *self.remaining = self
            .remaining
            .checked_sub(n as u64)
            .ok_or_else(|| invalid("package expanded byte limit exceeded"))?;
        Ok(n)
    }
}

/// Validates an APK data tar before invoking native apk or publishing an artifact.
pub(super) fn validate_apk_tar(
    input: impl Read,
    remaining: &mut ArchiveLimits,
    protected: &[&str],
    mut visit: impl FnMut(&Path, bool) -> io::Result<()>,
) -> io::Result<()> {
    let mut tar = TarReader::new(input, TarFormat::ApkData);
    let mut paths = HashMap::new();
    while let Some(member) = tar.next(remaining)? {
        let path = &member.path;
        let kind = member.kind;
        if under_mount(path, protected)
            && !(kind.is_dir() && protected.iter().any(|dir| path == Path::new(dir)))
        {
            return Err(invalid("APK cannot write to a protected path"));
        }
        match kind {
            EntryType::Directory => {
                empty_body(member.size)?;
                member.mode?;
            }
            EntryType::Regular | EntryType::Continuous => {
                leaf(path)?;
                member.mode?;
                tar.skip(member.size)?;
            }
            EntryType::Symlink => {
                leaf(path)?;
                empty_body(member.size)?;
                symlink_target(path, member.link()?, ArchiveLayout::Package)?;
            }
            EntryType::Link => {
                leaf(path)?;
                empty_body(member.size)?;
                let target = member_path(member.link()?)?;
                if under_mount(&target, protected)
                    || !matches!(
                        paths.get(&target),
                        Some(EntryType::Regular | EntryType::Continuous | EntryType::Link)
                    )
                {
                    return Err(invalid("APK hardlink must name a preceding regular file"));
                }
            }
            _ => return Err(invalid("unsupported APK data member type")),
        }
        visit(path, kind.is_dir())?;
        if paths.insert(member.path, kind).is_some() {
            return Err(invalid("duplicate APK data member"));
        }
    }
    for path in paths.keys() {
        for parent in path.ancestors().skip(1) {
            if let Some(kind) = paths.get(parent) {
                if !kind.is_dir() {
                    return Err(invalid("APK member descends through a non-directory"));
                }
                // That directory's ancestors will also be checked.
                break;
            }
        }
    }
    Ok(())
}

fn apk_octal(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .skip_while(|&&byte| matches!(byte, b'0'..=b'7'))
        .all(|&byte| matches!(byte, 0 | b' '))
}

fn arch_metadata(path: &Path) -> bool {
    matches!(
        path.as_os_str().as_bytes(),
        b".PKGINFO" | b".BUILDINFO" | b".MTREE" | b".INSTALL" | b".CHANGELOG"
    )
}

fn under_mount(path: &Path, mount_dirs: &[&str]) -> bool {
    mount_dirs.iter().any(|mount| path.starts_with(mount))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bounded_size(size: u64, max: u64) -> io::Result<usize> {
    if size > max {
        return Err(invalid("oversized archive metadata"));
    }
    usize::try_from(size).map_err(|_| invalid("unrepresentable archive size"))
}

fn empty_body(size: u64) -> io::Result<()> {
    if size == 0 {
        Ok(())
    } else {
        Err(invalid("unexpected archive member body"))
    }
}

fn padding(input: &mut impl Read, size: u64, alignment: u64) -> io::Result<()> {
    let size = (size.wrapping_neg() & (alignment - 1)) as usize;
    let mut bytes = [0; 511];
    input.read_exact(&mut bytes[..size])?;
    if bytes[..size].iter().any(|&b| b != 0) {
        return Err(invalid("invalid archive padding"));
    }
    Ok(())
}

fn tail(input: &mut impl Read) -> io::Result<usize> {
    archive_tail(input, None)
}

fn archive_tail(input: &mut impl Read, obs_wire_size: Option<u64>) -> io::Result<usize> {
    // Reach EOF (also forcing a decoder to verify its footer), but cap record padding.
    let mut zeros = 0;
    let mut buffer = [0; 4096];
    loop {
        let len = buffer.len().min(MAX_TAIL - zeros + 1);
        let n = read_retry(input, &mut buffer[..len])?;
        if n == 0 {
            return Ok(zeros);
        }
        let prefix = buffer[..n].iter().position(|&b| b != 0).unwrap_or(n);
        zeros += prefix;
        if zeros > MAX_TAIL {
            return Err(invalid("unexpected data after archive end"));
        }
        if prefix != n {
            let size = obs_wire_size
                .filter(|&size| (size.wrapping_neg() & (CPIO_BLOCK_SIZE - 1)) == zeros as u64)
                .ok_or_else(|| invalid("unexpected data after archive end"))?;
            // GNU cpio writes its status immediately after the final padded 512-byte block.
            check_cpio_status(input, &buffer[prefix..n], size.div_ceil(CPIO_BLOCK_SIZE))?;
            return Ok(zeros);
        }
    }
}

fn read_retry(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn check_cpio_status(input: &mut impl Read, prefix: &[u8], blocks: u64) -> io::Result<()> {
    let unit = if blocks == 1 { "block" } else { "blocks" };
    let expected = format!("{blocks} {unit}\n");
    let suffix = expected
        .as_bytes()
        .strip_prefix(prefix)
        .ok_or_else(|| invalid("invalid OBS cpio block count"))?;
    let mut buffer = [0; 32]; // At most 20 decimal digits plus " blocks\n".
    input.read_exact(&mut buffer[..suffix.len()])?;
    if &buffer[..suffix.len()] != suffix || read_retry(input, &mut buffer[..1])? != 0 {
        return Err(invalid("invalid OBS cpio block count"));
    }
    Ok(())
}

#[derive(Default)]
struct TarExtensions {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    local_pax: bool,
}

impl TarExtensions {
    fn is_empty(&self) -> bool {
        self.path.is_none() && self.link.is_none() && self.size.is_none() && !self.local_pax
    }

    fn pax(&mut self, mut body: &[u8], global: bool) -> io::Result<()> {
        if !global && std::mem::replace(&mut self.local_pax, true) {
            return Err(invalid("duplicate local PAX header"));
        }
        while !body.is_empty() {
            let space = body
                .iter()
                .position(|&b| b == b' ')
                .ok_or_else(|| invalid("missing PAX record length"))?;
            let len = bounded_size(decimal(&body[..space])?, MAX_PAX)?;
            if len <= space + 1 || len > body.len() {
                return Err(invalid("invalid PAX record length"));
            }
            let (record, rest) = body.split_at(len);
            body = rest;
            let record = record[space + 1..]
                .strip_suffix(b"\n")
                .ok_or_else(|| invalid("unterminated PAX record"))?;
            let equals = record
                .iter()
                .position(|&b| b == b'=')
                .filter(|&i| i != 0)
                .ok_or_else(|| invalid("invalid PAX record"))?;
            let key = &record[..equals];
            let value = &record[equals + 1..];
            if key.starts_with(b"GNU.sparse")
                || matches!(key, b"SCHILY.realsize" | b"SUN.holesdata")
                || (key == b"SCHILY.filetype" && value == b"sparse")
            {
                return Err(invalid("sparse tar members are not supported"));
            }
            match key {
                b"path" | b"linkpath" | b"size" if global => {
                    return Err(invalid("global PAX path or size is not supported"));
                }
                b"path" => set_once(&mut self.path, value.to_vec())?,
                b"linkpath" => set_once(&mut self.link, value.to_vec())?,
                b"size" => set_once(&mut self.size, decimal(value)?)?,
                // Do not apply archived ownership, ACLs, capabilities, xattrs, or timestamps.
                _ => {}
            }
        }
        Ok(())
    }
}

fn set_once<T>(field: &mut Option<T>, value: T) -> io::Result<()> {
    if field.replace(value).is_some() {
        return Err(invalid("duplicate tar extension field"));
    }
    Ok(())
}

fn decimal(bytes: &[u8]) -> io::Result<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid("invalid PAX number"));
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| invalid("oversized PAX number"))
}

struct CpioHeader {
    identity: [u32; 3],
    mode: u32,
    links: u32,
    size: u64,
    name_size: usize,
    checksum: Option<u32>,
}

impl CpioHeader {
    fn read(input: &mut impl Read) -> io::Result<Self> {
        let mut bytes = [0; 110];
        input.read_exact(&mut bytes)?;
        let crc = match &bytes[..6] {
            b"070701" => false,
            b"070702" => true,
            _ => return Err(invalid("unsupported cpio header")),
        };
        let mut fields = [0; 13];
        for (field, digits) in fields.iter_mut().zip(bytes[6..].as_chunks::<8>().0) {
            *field = std::str::from_utf8(digits)
                .ok()
                .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .ok_or_else(|| invalid("invalid newc number"))?;
        }
        let [
            ino,
            mode,
            _,
            _,
            links,
            _,
            size,
            major,
            minor,
            _,
            _,
            name_size,
            check,
        ] = fields;
        if !(2..=MAX_PATH as u32 + 1).contains(&name_size) || (!crc && check != 0) {
            return Err(invalid("invalid newc name size or checksum"));
        }
        Ok(Self {
            identity: [major, minor, ino],
            mode,
            links,
            size: u64::from(size),
            name_size: name_size as usize,
            checksum: crc.then_some(check),
        })
    }
}

struct CpioData<'a, R> {
    input: &'a mut R,
    checksum: Option<u32>,
}

impl<R: Read> Read for CpioData<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buffer)?;
        if let Some(checksum) = &mut self.checksum {
            *checksum = buffer[..n]
                .iter()
                .fold(*checksum, |sum, &b| sum.wrapping_add(u32::from(b)));
        }
        Ok(n)
    }
}

struct CpioGroup {
    mode: u32,
    links: u32,
    body: Option<PathBuf>,
    empty: Vec<PathBuf>,
}

fn raw_path(bytes: &[u8]) -> io::Result<&Path> {
    if bytes.is_empty() || bytes.len() > MAX_PATH || bytes.contains(&0) {
        return Err(invalid("invalid archive path"));
    }
    Ok(Path::new(OsStr::from_bytes(bytes)))
}

fn member_path(bytes: &[u8]) -> io::Result<PathBuf> {
    let mut path = PathBuf::new();
    for component in raw_path(bytes)?.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) if name.len() <= MAX_COMPONENT => path.push(name),
            _ => return Err(invalid("unsafe archive member path")),
        }
    }
    Ok(path)
}

fn root_path(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

fn leaf(path: &Path) -> io::Result<&OsStr> {
    path.file_name()
        .ok_or_else(|| invalid("archive member has no final component"))
}

fn open(
    dir: impl AsFd,
    path: impl rustix::path::Arg,
    flags: OFlags,
    mode: Mode,
) -> rustix::io::Result<OwnedFd> {
    fs::openat2(
        dir,
        path,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        mode,
        RESOLVE,
    )
}

fn open_parent<'a>(root: &File, canonical: &'a Path) -> io::Result<(OwnedFd, &'a OsStr)> {
    let parent = canonical
        .parent()
        .ok_or_else(|| invalid("missing archive parent directory"))?;
    let fd = open(
        root,
        root_path(parent),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )?;
    Ok((fd, leaf(canonical)?))
}

struct Tree<'a> {
    root: &'a File,
    remaining: &'a mut ArchiveLimits,
    protected: &'a [&'a str],
    layout: ArchiveLayout,
    seen: HashSet<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveLayout {
    Package,
    ObsSource,
}

impl ArchiveLayout {
    fn prepare_leaf(self, parent: &OwnedFd, name: &OsStr) -> io::Result<()> {
        match self {
            Self::Package => replace_leaf(parent, name),
            // Creation syscalls below all fail if the leaf already exists.
            Self::ObsSource => Ok(()),
        }
    }
}

impl<'a> Tree<'a> {
    fn new(
        root: &'a File,
        remaining: &'a mut ArchiveLimits,
        protected: &'a [&'a str],
        layout: ArchiveLayout,
    ) -> Self {
        Self {
            root,
            remaining,
            protected,
            layout,
            seen: HashSet::new(),
        }
    }

    fn directory(&mut self, path: &Path, mode: u32) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return self.record(path);
        }
        let (_, canonical) = self.reserve(path)?;
        let (_, resolved) = self.resolve_dir(&canonical, true, true)?;
        let dir = open(
            self.root,
            root_path(&resolved),
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        if !resolved.as_os_str().is_empty() {
            // Keep the owner's access for subsequent packages, and retain directory stickiness.
            fs::fchmod(dir, Mode::from_bits_truncate((mode & 0o1777) | 0o700))?;
        }
        Ok(())
    }

    fn record(&mut self, canonical: &Path) -> io::Result<()> {
        if !self.seen.insert(canonical.to_path_buf()) {
            return Err(invalid("duplicate archive member"));
        }
        Ok(())
    }

    fn reserve(&mut self, path: &Path) -> io::Result<(OwnedFd, PathBuf)> {
        let (parent, canonical) = self.resolve_parent(path, true)?;
        self.record(&canonical)?;
        Ok((parent, canonical))
    }

    fn resolve_parent(&mut self, path: &Path, create: bool) -> io::Result<(OwnedFd, PathBuf)> {
        let name = leaf(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing archive parent directory"))?;
        let (fd, mut canonical) = self.resolve_dir(parent, create, false)?;
        push_component(&mut canonical, name)?;
        if under_mount(&canonical, self.protected) {
            return Err(invalid(
                "archive cannot access runtime paths through aliases",
            ));
        }
        Ok((fd, canonical))
    }

    fn resolve_dir(
        &mut self,
        path: &Path,
        create: bool,
        final_member: bool,
    ) -> io::Result<(OwnedFd, PathBuf)> {
        if under_mount(path, self.protected) {
            return Err(invalid(
                "archive cannot access runtime paths through aliases",
            ));
        }
        match self.root_dir(path) {
            Ok(fd) => return Ok((fd, path.to_path_buf())),
            Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => {}
            Err(error) => return Err(error.into()),
        }
        // Walk aliases in userspace. Each kernel lookup is relative to an already opened
        // directory and cannot follow symlinks or cross a mount; `..` pops our own stack.
        let mut expanded = Vec::new();
        let mut components = path.components();
        let mut canonical = PathBuf::new();
        let mut fd = self.root_dir(&canonical)?;
        let mut followed = 0;
        loop {
            let component = if let Some(component) = expanded.pop() {
                Cow::Owned(component)
            } else if let Some(component) = components.next() {
                Cow::Borrowed(component.as_os_str())
            } else {
                return Ok((fd, canonical));
            };
            let component = component.as_ref();
            if component == "." {
                continue;
            }
            if component == ".." {
                if !canonical.pop() {
                    return Err(invalid("archive symlink leaves its root"));
                }
                fd = self.root_dir(&canonical)?;
                continue;
            }
            if self.protected.iter().any(|mount| {
                let mount = Path::new(mount);
                mount.parent() == Some(canonical.as_path()) && mount.file_name() == Some(component)
            }) {
                return Err(invalid(
                    "archive cannot access runtime paths through aliases",
                ));
            }
            let next = match open(&fd, component, OFlags::PATH, Mode::empty()) {
                Err(Errno::NOENT) if create => {
                    if !final_member
                        || !expanded.is_empty()
                        || components.clone().next().is_some()
                        || followed != 0
                    {
                        self.remaining.member(0)?;
                    }
                    fs::mkdirat(&fd, component, Mode::from_bits_truncate(0o755))?;
                    open(
                        &fd,
                        component,
                        OFlags::PATH | OFlags::DIRECTORY,
                        Mode::empty(),
                    )?
                }
                result => result?,
            };
            match FileType::from_raw_mode(fs::fstat(&next)?.st_mode) {
                FileType::Directory => {
                    push_component(&mut canonical, component)?;
                    fd = next;
                }
                FileType::Symlink => {
                    if self.layout == ArchiveLayout::ObsSource {
                        return Err(invalid("OBS cpio member has a symlink ancestor"));
                    }
                    followed += 1;
                    if followed > MAX_SYMLINKS {
                        return Err(invalid("too many archive directory aliases"));
                    }
                    let target = fs::readlinkat(&next, "", Vec::new())?;
                    let target = raw_path(target.as_bytes())?;
                    if target.is_absolute() {
                        canonical.clear();
                        fd = self.root_dir(&canonical)?;
                    }
                    expanded.extend(
                        target
                            .components()
                            .rev()
                            .filter(|part| *part != Component::RootDir)
                            .map(|part| part.as_os_str().to_os_string()),
                    );
                }
                _ => return Err(invalid("archive parent is not a directory")),
            }
        }
    }

    fn root_dir(&self, path: &Path) -> rustix::io::Result<OwnedFd> {
        open(
            self.root,
            root_path(path),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
    }

    fn tar_links(&mut self, mut links: Vec<(PathBuf, PathBuf)>) -> io::Result<()> {
        for (_, source) in &mut links {
            *source = self.resolve_parent(source, false)?.1;
        }
        let by_destination: HashMap<_, _> = links
            .iter()
            .enumerate()
            .map(|(index, (destination, _))| (destination.as_path(), index))
            .collect();
        let mut states = vec![LinkState::Pending; links.len()];
        let mut chain = Vec::new();
        for start in 0..links.len() {
            let mut index = start;
            loop {
                match states[index] {
                    LinkState::Linked => break,
                    LinkState::Visiting => return Err(invalid("cycle in tar hardlinks")),
                    LinkState::Pending => {
                        states[index] = LinkState::Visiting;
                        chain.push(index);
                        if let Some(&dependency) = by_destination.get(links[index].1.as_path()) {
                            index = dependency;
                        } else {
                            break;
                        }
                    }
                }
            }
            while let Some(index) = chain.pop() {
                let (destination, source) = &links[index];
                hardlink(self.root, source, destination, self.layout)?;
                states[index] = LinkState::Linked;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum LinkState {
    Pending,
    Visiting,
    Linked,
}

fn push_component(path: &mut PathBuf, name: &OsStr) -> io::Result<()> {
    let separator = usize::from(!path.as_os_str().is_empty());
    if name.len() > MAX_COMPONENT || path.as_os_str().len() + separator + name.len() > MAX_PATH {
        return Err(invalid("expanded archive path is too long"));
    }
    path.push(name);
    Ok(())
}

fn replace_leaf(parent: &OwnedFd, name: &OsStr) -> io::Result<()> {
    match open(parent, name, OFlags::PATH, Mode::empty()) {
        Ok(fd) => match FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) {
            FileType::RegularFile | FileType::Symlink => {
                // Never truncate a possibly shared inode from an earlier package.
                fs::unlinkat(parent, name, AtFlags::empty())?;
                Ok(())
            }
            _ => Err(invalid("cannot replace archive directory or special file")),
        },
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn file(
    parent: &OwnedFd,
    name: &OsStr,
    mode: u32,
    size: u64,
    input: &mut impl Read,
    layout: ArchiveLayout,
) -> io::Result<()> {
    layout.prepare_leaf(parent, name)?;
    let mut file = File::from(open(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_bits_truncate(0o600),
    )?);
    copy_member(input, &mut file, size)?;
    fs::fchmod(file, Mode::from_bits_truncate(mode & 0o777))?;
    Ok(())
}

fn copy_member(input: &mut impl Read, output: &mut impl io::Write, size: u64) -> io::Result<()> {
    if io::copy(&mut input.take(size), output)? != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated archive member",
        ));
    }
    Ok(())
}

fn symlink_target<'a>(
    path: &Path,
    target: &'a [u8],
    layout: ArchiveLayout,
) -> io::Result<(&'a Path, usize)> {
    let input = raw_path(target)?;
    let depth = path.components().count() - 1;
    let parent_limit = match layout {
        ArchiveLayout::Package => depth,
        ArchiveLayout::ObsSource if depth > 0 && input.is_relative() => depth - 1,
        ArchiveLayout::ObsSource => return Err(invalid("OBS cpio symlink leaves its source tree")),
    };
    let mut parents = 0;
    let mut normal = false;
    for component in input.components() {
        match component {
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir if !normal && !input.is_absolute() && parents < parent_limit => {
                parents += 1;
            }
            Component::Normal(name) if name.len() <= MAX_COMPONENT => {
                normal = true;
            }
            // Do not lexically collapse a `..` following a component that may be a
            // symlink; changing that ordering changes how Linux interprets the target.
            _ => return Err(invalid("unsafe archive symlink target")),
        }
    }
    Ok((input, depth))
}

fn symlink(parent: &OwnedFd, path: &Path, target: &[u8], layout: ArchiveLayout) -> io::Result<()> {
    let (input, depth) = symlink_target(path, target, layout)?;
    let rewritten;
    let target = if input.is_absolute() {
        // Preserve package-root semantics even when the tree is inspected outside the sandbox.
        let mut relative = PathBuf::new();
        for _ in 0..depth {
            relative.push("..");
        }
        if let Some(start) = target.iter().position(|&byte| byte != b'/') {
            relative.push(OsStr::from_bytes(&target[start..]));
        }
        rewritten = relative;
        root_path(&rewritten)
    } else {
        input
    };
    if target.as_os_str().len() > MAX_PATH {
        return Err(invalid("expanded archive symlink target is too long"));
    }
    let name = leaf(path)?;
    layout.prepare_leaf(parent, name)?;
    fs::symlinkat(target, parent, name)?;
    Ok(())
}

fn hardlink(
    root: &File,
    source: &Path,
    destination: &Path,
    layout: ArchiveLayout,
) -> io::Result<()> {
    let (src_dir, source) = open_parent(root, source)?;
    let src = open(&src_dir, source, OFlags::PATH, Mode::empty())?;
    let mode = fs::fstat(src)?.st_mode;
    if FileType::from_raw_mode(mode) != FileType::RegularFile || mode & 0o6000 != 0 {
        return Err(invalid(
            "archive hardlink target is not an unprivileged regular file",
        ));
    }
    let (dst_dir, destination) = open_parent(root, destination)?;
    layout.prepare_leaf(&dst_dir, destination)?;
    fs::linkat(&src_dir, source, &dst_dir, destination, AtFlags::empty())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveLimits, EntryType, Header, MAX_TAIL, extract_arch_tar, extract_cpio,
        extract_cpio_with_quota, extract_obscpio, extract_tar, extract_tar_with_quota,
        validate_obscpio,
    };
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use tempfile::{TempDir, tempdir};

    const LIMITS: ArchiveLimits = ArchiveLimits {
        bytes: 4096,
        files: 32,
    };

    fn sandbox() -> (TempDir, File) {
        let dir = tempdir().expect("create private extraction directory");
        let root = File::open(dir.path()).expect("open extraction root");
        (dir, root)
    }

    fn tar(entries: &[(EntryType, &str, &[u8])]) -> Vec<u8> {
        let mut archive = Vec::new();
        for &(kind, name, bytes) in entries {
            let mut header = Header::new_ustar();
            header.set_entry_type(kind);
            header.set_mode(0o6755);
            // Write names verbatim so tests can cover names a tar writer won't emit.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            let body = if kind.is_symlink() || kind.is_hard_link() {
                header
                    .set_link_name_literal(bytes)
                    .expect("set test link target");
                &[][..]
            } else {
                bytes
            };
            header.set_size(body.len() as u64);
            header.set_cksum();
            archive.extend_from_slice(header.as_bytes());
            archive.extend_from_slice(body);
            archive.resize(archive.len().next_multiple_of(512), 0);
        }
        archive.resize(archive.len() + 1024, 0);
        archive
    }

    fn cpio_entry(
        archive: &mut Vec<u8>,
        identity: (u32, u32),
        mode: u32,
        name: &str,
        body: &[u8],
        crc: bool,
    ) {
        let (inode, links) = identity;
        let magic = if crc { "070702" } else { "070701" };
        let checksum = if crc {
            body.iter().map(|&b| u32::from(b)).sum::<u32>()
        } else {
            0
        };
        let header = format!(
            "{magic}{inode:08x}{mode:08x}{:016x}{links:08x}{:08x}{:08x}{:032x}{:08x}{checksum:08x}",
            0,
            0,
            body.len(),
            0,
            name.len() + 1
        );
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(name.as_bytes());
        archive.resize((archive.len() + 1).next_multiple_of(4), 0);
        archive.extend_from_slice(body);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }

    fn cpio_end(archive: &mut Vec<u8>) {
        cpio_entry(archive, (0, 1), 0, "TRAILER!!!", b"", false);
    }

    #[test]
    fn obs_cpio_accepts_gnu_block_status_without_relaxing_package_extraction() -> io::Result<()> {
        struct Fragmented<'a>(&'a [u8]);

        impl Read for Fragmented<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let len = buffer.len().min(1);
                self.0.read(&mut buffer[..len])
            }
        }

        let body = [b'x'; 512];
        let mut archive = Vec::new();
        cpio_entry(&mut archive, (1, 1), 0o100644, "dir/input", &body, true);
        cpio_end(&mut archive);
        let (dir, root) = sandbox();
        let mut validation_quota = LIMITS;
        let mut extraction_quota = LIMITS;
        let end = archive.len();
        archive.resize(1024, 0);
        for input in [&archive[..end], &archive[..end + 1], &archive[..]] {
            let (_dir, root) = sandbox();
            let mut quota = LIMITS;
            validate_obscpio(input, &root, &mut quota)?;
            assert_eq!(
                quota,
                ArchiveLimits {
                    bytes: 3584,
                    files: 30
                }
            );
        }
        archive.extend_from_slice(b"2 blocks\n");
        let (_validation_dir, validation_root) = sandbox();
        validate_obscpio(
            Fragmented(&archive),
            &validation_root,
            &mut validation_quota,
        )?;
        extract_obscpio(archive.as_slice(), &root, &mut extraction_quota)?;
        assert_eq!(fs::read(dir.path().join("dir/input"))?, body);
        assert_eq!(
            extraction_quota,
            ArchiveLimits {
                bytes: 3584,
                files: 30
            }
        );
        assert_eq!(validation_quota, extraction_quota);
        let (_dir, root) = sandbox();
        assert!(extract_cpio(archive.as_slice(), &root, LIMITS).is_err());
        Ok(())
    }

    #[test]
    fn obs_cpio_requires_exact_aligned_status_and_eof() -> io::Result<()> {
        let mut archive = Vec::new();
        cpio_end(&mut archive);
        for (status_offset, status) in [
            (511, &b"1 block\n"[..]),
            (512, &b"2 blocks\n"[..]),
            (512, &b"01 block\n"[..]),
            (512, &b"1 blocks\n"[..]),
            (512, &b"1 block"[..]),
            (512, &b"1 block\n\0"[..]),
            (512, &b"1 block\n1 block\n"[..]),
            (513, &b"1 block\n"[..]),
            (1024, &b"2 blocks\n"[..]),
        ] {
            let mut fixture = archive.clone();
            fixture.resize(status_offset, 0);
            fixture.extend_from_slice(status);
            let (_dir, root) = sandbox();
            let mut quota = LIMITS;
            assert!(
                validate_obscpio(fixture.as_slice(), &root, &mut quota).is_err(),
                "accepted status {status:?} at {status_offset}",
            );
        }
        let mut fixture = archive.clone();
        fixture.resize(512, 0);
        fixture.extend_from_slice(b"1 block\n");
        let (_dir, root) = sandbox();
        let mut quota = LIMITS;
        validate_obscpio(fixture.as_slice(), &root, &mut quota)?;

        archive.resize(archive.len() + MAX_TAIL + 1, 0);
        assert!(validate_obscpio(archive.as_slice(), &root, &mut quota).is_err());
        Ok(())
    }

    #[test]
    fn obs_cpio_preflight_checks_members_and_expansion_limits() {
        for entries in [
            &[(0o120777, "out", &b"../outside"[..])][..],
            &[(0o120777, "out", &b"other"[..])],
            &[(0o120777, "tree/out", &b"../outside"[..])],
            &[(0o120777, "tree/out", &b"/outside"[..])],
            &[(0o100644, "../outside", &b""[..])],
            &[(0o100644, "file", &b""[..]), (0o100644, "./file", &b""[..])],
            &[(0o020644, "device", &b""[..])],
            &[
                (0o120777, "tree/alias", &b"dir"[..]),
                (0o100644, "tree/alias/file", &b""[..]),
            ],
        ] {
            let mut archive = Vec::new();
            for &(mode, name, body) in entries {
                cpio_entry(&mut archive, (1, 1), mode, name, body, false);
            }
            cpio_end(&mut archive);
            let (_dir, root) = sandbox();
            let mut quota = LIMITS;
            assert!(
                validate_obscpio(archive.as_slice(), &root, &mut quota).is_err(),
                "accepted invalid members {entries:?}",
            );
        }

        let mut archive = Vec::new();
        cpio_entry(&mut archive, (1, 1), 0o100644, "a/b", b"data", true);
        let body_end = archive.len();
        cpio_end(&mut archive);
        for (input, mut quota) in [
            (&archive[..body_end - 1], LIMITS),
            (&archive[..], ArchiveLimits { bytes: 3, files: 2 }),
            (&archive[..], ArchiveLimits { bytes: 4, files: 1 }),
        ] {
            let (_dir, root) = sandbox();
            assert!(validate_obscpio(input, &root, &mut quota).is_err());
        }
        archive[body_end - 1] ^= 1;
        let (_dir, root) = sandbox();
        let mut quota = LIMITS;
        assert!(validate_obscpio(archive.as_slice(), &root, &mut quota).is_err());
    }

    #[test]
    fn obs_cpio_preflight_preserves_topology_and_rejects_overwrites() -> io::Result<()> {
        let mut archive = Vec::new();
        cpio_entry(&mut archive, (1, 2), 0o100644, "tree/sub/hard", b"", false);
        cpio_entry(&mut archive, (1, 2), 0o100644, "tree/file", b"data", true);
        cpio_entry(
            &mut archive,
            (2, 1),
            0o120777,
            "tree/sub/link",
            b"../file",
            false,
        );
        cpio_end(&mut archive);

        let mut duplicate = Vec::new();
        cpio_entry(
            &mut duplicate,
            (1, 1),
            0o100644,
            "tree/file",
            b"replacement",
            false,
        );
        cpio_end(&mut duplicate);

        let (dir, root) = sandbox();
        let mut quota = LIMITS;
        validate_obscpio(archive.as_slice(), &root, &mut quota)?;
        assert_eq!(
            fs::read_link(dir.path().join("tree/sub/link"))?,
            Path::new("../file")
        );
        assert_eq!(fs::metadata(dir.path().join("tree/file"))?.len(), 0);
        assert!(validate_obscpio(duplicate.as_slice(), &root, &mut quota).is_err());
        assert_same_inode(dir.path(), "tree/file", "tree/sub/hard");

        let (dir, root) = sandbox();
        let mut quota = LIMITS;
        extract_obscpio(archive.as_slice(), &root, &mut quota)?;
        assert!(extract_obscpio(duplicate.as_slice(), &root, &mut quota).is_err());
        assert_eq!(fs::read(dir.path().join("tree/sub/link"))?, b"data");
        assert_same_inode(dir.path(), "tree/file", "tree/sub/hard");
        Ok(())
    }

    fn assert_same_inode(dir: &Path, a: &str, b: &str) {
        let a = fs::metadata(dir.join(a)).expect("read first hardlink metadata");
        let b = fs::metadata(dir.join(b)).expect("read second hardlink metadata");
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
    }

    #[test]
    fn arch_bootstrap_skips_metadata_but_still_charges_it_to_the_quota() -> io::Result<()> {
        let (dir, root) = sandbox();
        let archive = tar(&[
            (EntryType::Regular, ".PKGINFO", b"pkgname = demo\n"),
            (EntryType::Regular, ".INSTALL", b"package script"),
            (EntryType::Regular, "usr/bin/tool", b"payload"),
        ]);
        let mut quota = LIMITS;
        extract_arch_tar(archive.as_slice(), &root, &mut quota, &[])?;
        assert_eq!(fs::read(dir.path().join("usr/bin/tool"))?, b"payload");
        assert!(!dir.path().join(".PKGINFO").exists());
        assert!(!dir.path().join(".INSTALL").exists());
        assert_eq!(quota.bytes, LIMITS.bytes - 36);

        let (_dir, root) = sandbox();
        let mut quota = ArchiveLimits {
            bytes: 14,
            ..LIMITS
        };
        assert!(extract_arch_tar(archive.as_slice(), &root, &mut quota, &[]).is_err());
        Ok(())
    }

    #[test]
    fn extracts_usrmerge_aliases_and_replaces_a_file_without_truncating_existing_links() {
        let (dir, root) = sandbox();
        let first = tar(&[
            (EntryType::Symlink, "bin", b"/usr/bin"),
            (EntryType::Link, "old", b"another"),
            (EntryType::Link, "another", b"bin/tool"),
            (EntryType::Regular, "usr/bin/tool", b"old content"),
        ]);
        let second = tar(&[
            (EntryType::Directory, "bin/", b""),
            (EntryType::Regular, "./bin/tool", b"new"),
            (EntryType::Symlink, "usr/bin/default", b"../bin/tool"),
        ]);
        extract_tar(first.as_slice(), &root, LIMITS).expect("extract first package");
        assert_same_inode(dir.path(), "usr/bin/tool", "old");
        assert_same_inode(dir.path(), "bin/tool", "another");
        extract_tar(second.as_slice(), &root, LIMITS).expect("extract second package");
        assert_eq!(
            fs::read(dir.path().join("usr/bin/default")).expect("read via symlink"),
            b"new",
        );
        assert_eq!(
            fs::read(dir.path().join("old")).expect("read old inode"),
            b"old content",
        );
        assert_eq!(
            fs::metadata(dir.path().join("bin/tool"))
                .expect("read tool mode")
                .permissions()
                .mode()
                & 0o7777,
            0o755,
        );
    }

    #[test]
    fn rejects_unsafe_and_duplicate_members() {
        let fixtures = [
            tar(&[(EntryType::Regular, "../outside", b"")]),
            tar(&[(EntryType::Regular, "/absolute", b"")]),
            tar(&[(EntryType::Symlink, "out", b"../outside")]),
            tar(&[(EntryType::Fifo, "pipe", b"")]),
            tar(&[(EntryType::GNUSparse, "sparse", b"")]),
            tar(&[
                (EntryType::XHeader, "pax", b"21 GNU.sparse.size=8\n"),
                (EntryType::Regular, "sparse", b""),
            ]),
            tar(&[
                (EntryType::Symlink, "bin", b"usr/bin"),
                (EntryType::Regular, "bin/tool", b"first"),
                (EntryType::Regular, "usr/bin/tool", b"second"),
            ]),
            tar(&[
                (EntryType::Symlink, "a", b"b"),
                (EntryType::Symlink, "b", b"a"),
                (EntryType::Regular, "a/file", b""),
            ]),
            tar(&[
                (EntryType::Link, "one", b"two"),
                (EntryType::Link, "two", b"one"),
            ]),
            tar(&[
                (EntryType::Symlink, "link", b"somewhere"),
                (EntryType::Link, "hardlink", b"link"),
            ]),
        ];
        for (index, archive) in fixtures.iter().enumerate() {
            let (_dir, root) = sandbox();
            assert!(
                extract_tar(archive.as_slice(), &root, LIMITS).is_err(),
                "accepted invalid archive {index}",
            );
        }
    }

    #[test]
    fn extracted_members_never_follow_an_escaping_directory_alias() {
        let (parent, _) = sandbox();
        let child = parent.path().join("private");
        fs::create_dir(&child).expect("create private child");
        std::os::unix::fs::symlink("..", child.join("out")).expect("create pre-existing alias");
        let root = File::open(&child).expect("open child");
        let archive = tar(&[(EntryType::Regular, "out/marker", b"test")]);
        assert!(extract_tar(archive.as_slice(), &root, LIMITS).is_err());
        assert!(!parent.path().join("marker").exists());
    }

    #[test]
    fn tar_extensions_are_applied_and_archive_end_is_checked() {
        let (dir, root) = sandbox();
        let archive = tar(&[
            (EntryType::XHeader, "pax", b"15 path=a/tool\n"),
            (EntryType::Regular, "unused", b"data"),
            (EntryType::GNULongName, "long", b"a/alias\0"),
            (EntryType::GNULongLink, "long", b"tool\0"),
            (EntryType::Symlink, "unused", b"unused"),
        ]);
        extract_tar(archive.as_slice(), &root, LIMITS).expect("extract PAX and GNU members");
        assert_eq!(
            fs::read(dir.path().join("a/alias")).expect("read extended symlink"),
            b"data"
        );
        for len in [3, 1027, archive.len() - 1] {
            let (_dir, root) = sandbox();
            assert_eq!(
                extract_tar(&archive[..len], &root, LIMITS)
                    .expect_err("reject truncated tar")
                    .kind(),
                io::ErrorKind::UnexpectedEof,
            );
        }
        let mut trailing = archive;
        trailing.push(1);
        let (_dir, root) = sandbox();
        assert!(extract_tar(trailing.as_slice(), &root, LIMITS).is_err());
    }

    #[test]
    fn cpio_groups_defer_links_until_payload_arrives_and_support_empty_files() {
        let (dir, root) = sandbox();
        let mut archive = Vec::new();
        cpio_entry(&mut archive, (3, 1), 0o120777, "./bin", b"usr/bin", false);
        cpio_entry(&mut archive, (1, 2), 0o104755, "./bin/early", b"", false);
        cpio_entry(&mut archive, (2, 2), 0o100644, "empty-a", b"", false);
        cpio_entry(
            &mut archive,
            (1, 2),
            0o104755,
            "usr/bin/payload",
            b"rpm",
            true,
        );
        cpio_entry(&mut archive, (2, 2), 0o100644, "empty-b", b"", false);
        cpio_end(&mut archive);
        extract_cpio(archive.as_slice(), &root, LIMITS).expect("extract RPM-style newc");
        assert_eq!(
            fs::read(dir.path().join("bin/early")).expect("read deferred cpio link"),
            b"rpm",
        );
        assert_same_inode(dir.path(), "bin/early", "usr/bin/payload");
        assert_same_inode(dir.path(), "empty-a", "empty-b");
        assert_eq!(
            fs::metadata(dir.path().join("bin/early"))
                .expect("read cpio file mode")
                .permissions()
                .mode()
                & 0o7777,
            0o755,
        );
    }

    #[test]
    fn cpio_rejects_specials_corrupt_crc_duplicate_and_truncated_payloads() {
        let (dir, root) = sandbox();
        let mut checked = Vec::new();
        cpio_entry(&mut checked, (1, 1), 0o100644, "file", b"body", true);
        assert_eq!(
            extract_cpio(&checked[..118], &root, LIMITS)
                .expect_err("reject truncated cpio body")
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        checked[116] ^= 1;
        cpio_end(&mut checked);
        assert!(extract_cpio(checked.as_slice(), &root, LIMITS).is_err());
        let mut duplicate = Vec::new();
        cpio_entry(&mut duplicate, (1, 1), 0o100644, "file", b"one", false);
        cpio_entry(&mut duplicate, (2, 1), 0o100644, "./file", b"two", false);
        cpio_end(&mut duplicate);
        assert!(extract_cpio(duplicate.as_slice(), &root, LIMITS).is_err());
        let mut special = Vec::new();
        cpio_entry(&mut special, (1, 1), 0o020644, "device", b"", false);
        cpio_end(&mut special);
        assert!(extract_cpio(special.as_slice(), &root, LIMITS).is_err());
        assert!(!dir.path().join("device").exists());
    }

    #[test]
    fn extraction_charges_shared_quota_and_implicit_directories() {
        let (_dir, root) = sandbox();
        let mut remaining = ArchiveLimits { bytes: 4, files: 4 };
        let first = tar(&[(EntryType::Regular, "a/b/one", b"one")]);
        let mut second = Vec::new();
        cpio_entry(&mut second, (1, 1), 0o100644, "a/b/two", b"!", false);
        cpio_end(&mut second);
        extract_tar_with_quota(first.as_slice(), &root, &mut remaining)
            .expect("extract tar within shared quota");
        extract_cpio_with_quota(second.as_slice(), &root, &mut remaining)
            .expect("extract cpio within remaining quota");
        assert_eq!(remaining, ArchiveLimits { bytes: 0, files: 0 });
        let third = tar(&[(EntryType::Regular, "a/b/three", b"")]);
        assert!(extract_tar_with_quota(third.as_slice(), &root, &mut remaining).is_err());
        assert!(
            extract_tar(
                first.as_slice(),
                &root,
                ArchiveLimits { bytes: 2, files: 4 }
            )
            .is_err()
        );
    }

    #[test]
    fn fuzz_regressions_reach_filesystem_and_decoder_boundaries() {
        let (dir, root) = sandbox();
        let tar_seed = include_bytes!("../../fuzz/regressions/archive/tar-usrmerge");
        extract_tar(&tar_seed[1..], &root, LIMITS).expect("extract ustar fuzz seed");
        assert_same_inode(dir.path(), "bin/tool", "usr/bin/alias");

        let (dir, root) = sandbox();
        let cpio_seed = include_bytes!("../../fuzz/regressions/archive/cpio-deferred-hardlink");
        extract_cpio(&cpio_seed[1..], &root, LIMITS).expect("extract newc fuzz seed");
        assert_same_inode(dir.path(), "tool", "alias");
        assert_eq!(
            fs::read(dir.path().join("tool")).expect("read linked tool"),
            b"fixture"
        );

        for (seed, valid) in [
            (
                &include_bytes!("../../fuzz/regressions/archive/gzip-usrmerge")[..],
                true,
            ),
            (
                &include_bytes!("../../fuzz/regressions/archive/gzip-truncated-footer")[..],
                false,
            ),
        ] {
            let (dir, root) = sandbox();
            let decoder = flate2::bufread::MultiGzDecoder::new(&seed[1..]);
            let result = extract_tar(decoder, &root, LIMITS);
            if valid {
                result.expect("extract complete gzip seed");
                assert_same_inode(dir.path(), "bin/tool", "usr/bin/alias");
            } else {
                assert!(result.is_err(), "truncated gzip seed was accepted");
            }
        }
    }
}
