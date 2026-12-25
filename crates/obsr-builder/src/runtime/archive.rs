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
    mut input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
) -> io::Result<()> {
    let mut tree = Tree::new(root, remaining, &[]);
    let mut groups = HashMap::<[u32; 3], CpioGroup>::new();
    loop {
        let header = CpioHeader::read(&mut input)?;
        let mut name = [0; MAX_PATH + 1];
        let name = &mut name[..header.name_size];
        input.read_exact(name)?;
        let name = name
            .strip_suffix(b"\0")
            .ok_or_else(|| invalid("unterminated newc name"))?;
        padding(&mut input, (110 + header.name_size) as u64, 4)?;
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
                file(&parent, leaf(&path)?, header.mode, header.size, &mut data)?;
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
                    file(&parent, leaf(&path)?, header.mode, header.size, &mut data)?;
                    group.body = Some(path);
                }
            }
            0o120000 => {
                let mut target = [0; MAX_PATH];
                let size = bounded_size(header.size, MAX_PATH as u64)?;
                data.read_exact(&mut target[..size])?;
                symlink(&parent, &path, &target[..size])?;
            }
            _ => return Err(invalid("unsupported newc member type")),
        }
        if data.checksum != header.checksum {
            return Err(invalid("newc checksum mismatch"));
        }
        padding(&mut input, header.size, 4)?;
    }
    tail(&mut input)?;
    for mut group in groups.into_values() {
        let source = if let Some(source) = group.body {
            source
        } else if let Some(source) = group.empty.pop() {
            let (parent, name) = open_parent(root, &source)?;
            file(&parent, name, group.mode, 0, &mut io::empty())?;
            source
        } else {
            continue;
        };
        for destination in group.empty {
            hardlink(root, &source, &destination)?;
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
    mut input: impl Read,
    root: &File,
    remaining: &mut ArchiveLimits,
    mount_dirs: &[&str],
    arch: bool,
) -> io::Result<()> {
    let mut tree = Tree::new(root, remaining, mount_dirs);
    let mut extensions = TarExtensions::default();
    let mut links = Vec::new();
    let mut block = [0; 512];
    loop {
        input.read_exact(&mut block)?;
        if block == [0; 512] {
            if !extensions.is_empty() {
                return Err(invalid("tar extension without a member"));
            }
            input.read_exact(&mut block)?;
            if block != [0; 512] {
                return Err(invalid("invalid tar end marker"));
            }
            break;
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
        let kind = header.entry_type();
        let header_size = header.entry_size()?;
        match kind {
            EntryType::GNULongName | EntryType::GNULongLink => {
                tree.remaining.member(header_size)?;
                let mut body = vec![0; bounded_size(header_size, MAX_PATH as u64 + 1)?];
                input.read_exact(&mut body)?;
                if body.pop() != Some(0) {
                    return Err(invalid("unterminated GNU tar extension"));
                }
                let field = if kind == EntryType::GNULongName {
                    &mut extensions.path
                } else {
                    &mut extensions.link
                };
                set_once(field, body)?;
            }
            EntryType::XHeader | EntryType::XGlobalHeader => {
                tree.remaining.member(header_size)?;
                let mut body = vec![0; bounded_size(header_size, MAX_PAX)?];
                input.read_exact(&mut body)?;
                extensions.pax(&body, kind == EntryType::XGlobalHeader)?;
            }
            _ => {
                let current = std::mem::take(&mut extensions);
                let size = current.size.unwrap_or(header_size);
                tree.remaining.member(size)?;
                let name = header.path_bytes();
                let name = current.path.as_deref().unwrap_or(&name);
                let path = member_path(name)?;
                let directory = kind.is_dir() || (kind.is_file() && name.ends_with(b"/"));
                if arch && arch_metadata(&path) {
                    if !kind.is_file() || directory {
                        return Err(invalid("Arch metadata must be a regular file"));
                    }
                    tree.record(&path)?;
                    if io::copy(&mut (&mut input).take(size), &mut io::sink())? != size {
                        return Err(invalid("truncated Arch metadata"));
                    }
                } else if mount_dirs.iter().any(|mount| path == Path::new(mount)) && directory {
                    empty_body(size)?;
                    tree.record(&path)?;
                } else if under_mount(&path, mount_dirs) {
                    return Err(invalid("archive cannot write to a runtime mount"));
                } else if directory {
                    empty_body(size)?;
                    tree.directory(&path, header.mode()?)?;
                } else {
                    match kind {
                        EntryType::Regular | EntryType::Continuous => {
                            let (parent, path) = tree.reserve(&path)?;
                            file(&parent, leaf(&path)?, header.mode()?, size, &mut input)?;
                        }
                        EntryType::Symlink | EntryType::Link => {
                            empty_body(size)?;
                            let header_target = header.link_name_bytes();
                            let target = current
                                .link
                                .as_deref()
                                .or(header_target.as_deref())
                                .ok_or_else(|| invalid("missing tar link target"))?;
                            let (parent, path) = tree.reserve(&path)?;
                            if kind.is_symlink() {
                                symlink(&parent, &path, target)?;
                            } else {
                                let target = member_path(target)?;
                                if under_mount(&target, mount_dirs)
                                    || (arch && arch_metadata(&target))
                                {
                                    return Err(invalid(
                                        "archive cannot hardlink to a reserved path",
                                    ));
                                }
                                links.push((path, target));
                            }
                        }
                        _ => return Err(invalid("unsupported tar member type")),
                    }
                }
                padding(&mut input, size, 512)?;
                continue;
            }
        }
        padding(&mut input, header_size, 512)?;
    }
    tail(&mut input)?;
    tree.tar_links(links)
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

fn tail(input: &mut impl Read) -> io::Result<()> {
    // Reach EOF (also forcing a decoder to verify its footer), but cap record padding.
    let mut remaining = MAX_TAIL;
    let mut buffer = [0; 4096];
    loop {
        let len = buffer.len().min(remaining + 1);
        match input.read(&mut buffer[..len]) {
            Ok(0) => return Ok(()),
            Ok(n) if n <= remaining && buffer[..n].iter().all(|&b| b == 0) => remaining -= n,
            Ok(_) => return Err(invalid("unexpected data after archive end")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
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
    seen: HashSet<PathBuf>,
}

impl<'a> Tree<'a> {
    fn new(root: &'a File, remaining: &'a mut ArchiveLimits, protected: &'a [&'a str]) -> Self {
        Self {
            root,
            remaining,
            protected,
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
                hardlink(self.root, source, destination)?;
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
) -> io::Result<()> {
    replace_leaf(parent, name)?;
    let mut file = File::from(open(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_bits_truncate(0o600),
    )?);
    if io::copy(&mut input.take(size), &mut file)? != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated archive member",
        ));
    }
    fs::fchmod(file, Mode::from_bits_truncate(mode & 0o777))?;
    Ok(())
}

fn symlink(parent: &OwnedFd, path: &Path, target: &[u8]) -> io::Result<()> {
    let input = raw_path(target)?;
    let depth = path.components().count() - 1;
    let mut parents = 0;
    let mut normal = false;
    for component in input.components() {
        match component {
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir if !normal && !input.is_absolute() && parents < depth => {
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
    replace_leaf(parent, name)?;
    fs::symlinkat(target, parent, name)?;
    Ok(())
}

fn hardlink(root: &File, source: &Path, destination: &Path) -> io::Result<()> {
    let (src_dir, source) = open_parent(root, source)?;
    let src = open(&src_dir, source, OFlags::PATH, Mode::empty())?;
    let mode = fs::fstat(src)?.st_mode;
    if FileType::from_raw_mode(mode) != FileType::RegularFile || mode & 0o6000 != 0 {
        return Err(invalid(
            "archive hardlink target is not an unprivileged regular file",
        ));
    }
    let (dst_dir, destination) = open_parent(root, destination)?;
    replace_leaf(&dst_dir, destination)?;
    fs::linkat(&src_dir, source, &dst_dir, destination, AtFlags::empty())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveLimits, EntryType, Header, extract_arch_tar, extract_cpio, extract_cpio_with_quota,
        extract_tar, extract_tar_with_quota,
    };
    use std::fs::{self, File};
    use std::io;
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
