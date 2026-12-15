//! Bounded newc transfers for service staging directories.

use std::fmt;
use std::fs::{File, FileTimes};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};
use std::time::{Duration, SystemTime};

use rustix::fs::{self, AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::path::Arg;

const MAGIC: &[u8; 6] = b"070701";
const HEADER_LEN: usize = 110;
const TRAILER: &str = "TRAILER!!!";
const OLD_DIR: &str = ".old";
const OLD_PREFIX: &str = ".old/";
const MAX_LEAF_LEN: usize = 255;
const MAX_NAME_LEN: usize = OLD_PREFIX.len() + MAX_LEAF_LEN + 1;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);
const CREATE_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Aggregate payload and member limits; newc framing does not consume either budget.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArchiveLimits {
    pub bytes: u64,
    pub files: usize,
    pub allow_old: bool,
}

impl ArchiveLimits {
    fn consume(&mut self, size: u64) -> Result<(), ArchiveError> {
        self.files = self
            .files
            .checked_sub(1)
            .ok_or(ArchiveError::Limit("archive file count exceeded"))?;
        self.bytes = self
            .bytes
            .checked_sub(size)
            .ok_or(ArchiveError::Limit("archive payload size exceeded"))?;
        Ok(())
    }
}

/// A transfer failed because of a size limit, invalid contents, or an I/O error.
#[derive(Debug)]
pub(crate) enum ArchiveError {
    Limit(&'static str),
    Invalid(&'static str),
    Io(io::Error),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(message) | Self::Invalid(message) => f.write_str(message),
            Self::Io(error) => write!(f, "archive I/O: {error}"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ArchiveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Errno> for ArchiveError {
    fn from(error: Errno) -> Self {
        Self::Io(error.into())
    }
}

/// Extract into an existing private staging root, never replacing existing entries.
///
/// On error the caller must discard the staging directory. Historical files are
/// staged with read-only permissions; execution must also prevent replacement.
pub(crate) fn extract(
    mut reader: impl Read,
    into: &Path,
    mut limits: ArchiveLimits,
) -> Result<(), ArchiveError> {
    let root = open_directory(into)?;
    let mut old = None;
    let mut name_buf = [0; MAX_NAME_LEN];
    loop {
        let header = Header::read(&mut reader)?;
        let name_field = &mut name_buf[..header.name_len];
        read_exact(&mut reader, name_field)?;
        read_padding(&mut reader, (HEADER_LEN + header.name_len) as u64)?;
        let name = name_field
            .strip_suffix(b"\0")
            .and_then(|name| std::str::from_utf8(name).ok())
            .ok_or(ArchiveError::Invalid("invalid newc member name"))?;
        if name == TRAILER {
            if header.size != 0 {
                return Err(ArchiveError::Invalid("newc trailer has a payload"));
            }
            return read_tail(&mut reader);
        }
        if !FileType::from_raw_mode(header.mode).is_file() {
            return Err(ArchiveError::Invalid("newc member is not a regular file"));
        }
        let historical = name.strip_prefix(OLD_PREFIX);
        let leaf = historical.unwrap_or(name);
        validate_leaf(leaf)?;
        if historical.is_some() && !limits.allow_old {
            return Err(ArchiveError::Invalid("historical files are not allowed"));
        }
        limits.consume(header.size)?;

        let (parent, mode) = if historical.is_some() {
            let dir = match &mut old {
                Some(dir) => dir,
                absent @ None => {
                    fs::mkdirat(&root, OLD_DIR, Mode::from_raw_mode(0o755))
                        .map_err(create_error)?;
                    absent.insert(directory_at(&root, OLD_DIR)?)
                }
            };
            (&*dir, 0o444)
        } else {
            (&root, 0o644)
        };
        let fd = fs::openat(parent, leaf, CREATE_FLAGS, Mode::RUSR | Mode::WUSR)
            .map_err(create_error)?;
        let mut file = File::from(fd);
        copy_exact(&mut reader, &mut file, header.size)?;
        read_padding(&mut reader, header.size)?;
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(header.mtime));
        file.set_times(FileTimes::new().set_modified(modified))?;
        fs::fchmod(&file, Mode::from_raw_mode(mode))?;
    }
}

/// Write regular files in a completed staging directory without buffering their payloads.
pub(crate) fn pack(
    from: &Path,
    mut writer: impl Write,
    mut limits: ArchiveLimits,
) -> Result<(), ArchiveError> {
    let root = open_directory(from)?;
    pack_directory(&root, "", &mut writer, &mut limits)?;
    write_header(&mut writer, "", TRAILER, 0, 0, 0)?;
    writer.flush()?;
    Ok(())
}

/// Open a staged file without following any links in its path.
pub(crate) fn regular_file(path: &Path) -> Result<File, ArchiveError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(ArchiveError::Invalid("invalid staged file path"))?;
    validate_leaf(name)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let (file, _) = open_regular(&open_directory(parent)?, name)?;
    Ok(file)
}

fn pack_directory(
    dir: &OwnedFd,
    prefix: &str,
    writer: &mut impl Write,
    limits: &mut ArchiveLimits,
) -> Result<(), ArchiveError> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| ArchiveError::Invalid("invalid staged file name"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if name == OLD_DIR && prefix.is_empty() && limits.allow_old {
            let old = directory_at(dir, OLD_DIR)?;
            pack_directory(&old, OLD_PREFIX, writer, limits)?;
            continue;
        }
        validate_leaf(name)?;
        if prefix.is_empty() && name == TRAILER {
            return Err(ArchiveError::Invalid("file name is reserved by newc"));
        }
        let (mut file, stat) = open_regular(dir, name)?;
        let size = file_size(&stat)?;
        limits.consume(size)?;
        write_header(writer, prefix, name, 0o100644, stat.st_mtime as u32, size)?;
        copy_exact(&mut file, writer, size)?;
        let after = fs::fstat(&file)?;
        check_regular(&after)?;
        if file_size(&after)? != size {
            return Err(ArchiveError::Invalid("staged file size changed"));
        }
        writer.write_all(&[0; 3][..padding(size)])?;
    }
    Ok(())
}

fn validate_leaf(name: &str) -> Result<(), ArchiveError> {
    if name.is_empty()
        || name.len() > MAX_LEAF_LEN
        || matches!(name, "." | ".." | OLD_DIR)
        || name
            .as_bytes()
            .iter()
            .any(|&byte| byte == b'/' || byte == 0)
    {
        return Err(ArchiveError::Invalid("invalid flat archive member name"));
    }
    Ok(())
}

fn open_directory(path: &Path) -> Result<OwnedFd, ArchiveError> {
    if path.as_os_str().is_empty() {
        return Err(ArchiveError::Invalid("empty archive directory path"));
    }
    let mut dir = directory_at(CWD, if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => dir = directory_at(&dir, name)?,
            _ => return Err(ArchiveError::Invalid("invalid archive directory path")),
        }
    }
    Ok(dir)
}

fn directory_at(dir: impl AsFd, name: impl Arg) -> Result<OwnedFd, ArchiveError> {
    fs::openat(dir, name, DIR_FLAGS, Mode::empty()).map_err(|error| match error {
        Errno::LOOP | Errno::NOTDIR => ArchiveError::Invalid("unsafe archive directory"),
        error => error.into(),
    })
}

fn open_regular(dir: &OwnedFd, name: &str) -> Result<(File, Stat), ArchiveError> {
    // Reject special files before opening; the descriptor is checked again in
    // case the directory entry changed between the two operations.
    check_regular(&fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?)?;
    let fd = fs::openat(dir, name, READ_FLAGS, Mode::empty()).map_err(|error| match error {
        Errno::LOOP => ArchiveError::Invalid("staged file is a link"),
        error => error.into(),
    })?;
    let stat = fs::fstat(&fd)?;
    check_regular(&stat)?;
    Ok((File::from(fd), stat))
}

fn check_regular(stat: &Stat) -> Result<(), ArchiveError> {
    if stat.st_nlink != 1 || !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(ArchiveError::Invalid(
            "staged file is not a single-link regular file",
        ));
    }
    Ok(())
}

fn file_size(stat: &Stat) -> Result<u64, ArchiveError> {
    u64::try_from(stat.st_size).map_err(|_| ArchiveError::Invalid("invalid staged file size"))
}

fn create_error(error: Errno) -> ArchiveError {
    match error {
        Errno::EXIST | Errno::LOOP => ArchiveError::Invalid("archive member path already exists"),
        error => error.into(),
    }
}

struct Header {
    mode: u32,
    mtime: u32,
    size: u64,
    name_len: usize,
}

impl Header {
    fn read(reader: &mut impl Read) -> Result<Self, ArchiveError> {
        let mut header = [0; HEADER_LEN];
        read_exact(reader, &mut header)?;
        let raw = header
            .strip_prefix(MAGIC)
            .ok_or(ArchiveError::Invalid("invalid newc magic"))?;
        let (raw, _) = raw.as_chunks::<8>();
        let mut fields = [0_u32; 13];
        for (field, raw) in fields.iter_mut().zip(raw) {
            for &byte in raw {
                let digit = char::from(byte)
                    .to_digit(16)
                    .ok_or(ArchiveError::Invalid("invalid newc hexadecimal field"))?;
                *field = (*field << 4) | digit;
            }
        }
        let [
            _,
            mode,
            _,
            _,
            links,
            mtime,
            size,
            _,
            _,
            high,
            low,
            name_len,
            check,
        ] = fields;
        if links != 1 {
            return Err(ArchiveError::Invalid(
                "newc member has an invalid link count",
            ));
        }
        if check != 0 {
            return Err(ArchiveError::Invalid("unexpected newc checksum"));
        }
        let name_len = name_len as usize;
        if !(2..=MAX_NAME_LEN).contains(&name_len) {
            return Err(ArchiveError::Invalid("invalid newc name length"));
        }
        // srcstore uses the rdev fields for sizes at or above the newc limit.
        let size = match (size, high, low) {
            (size, 0, 0) => u64::from(size),
            (u32::MAX, high, low) => {
                let size = (u64::from(high) << 32) | u64::from(low);
                if size < u64::from(u32::MAX) {
                    return Err(ArchiveError::Invalid("invalid extended newc size"));
                }
                size
            }
            _ => return Err(ArchiveError::Invalid("unexpected newc device fields")),
        };
        Ok(Self {
            mode,
            mtime,
            size,
            name_len,
        })
    }
}

fn write_header(
    writer: &mut impl Write,
    prefix: &str,
    name: &str,
    mode: u32,
    mtime: u32,
    size: u64,
) -> Result<(), ArchiveError> {
    let name_len = prefix.len() + name.len() + 1;
    let name_start = HEADER_LEN + prefix.len();
    let end = HEADER_LEN + name_len;
    let (size, high, low) = if size >= u64::from(u32::MAX) {
        (u32::MAX, (size >> 32) as u32, size as u32)
    } else {
        (size as u32, 0, 0)
    };
    let mut header = [0; HEADER_LEN + MAX_NAME_LEN + 3];
    write!(
        &mut header[..HEADER_LEN],
        "07070100000000{mode:08x}000000000000000000000001{mtime:08x}{size:08x}0000000000000000{high:08x}{low:08x}{name_len:08x}00000000"
    )?;
    header[HEADER_LEN..name_start].copy_from_slice(prefix.as_bytes());
    header[name_start..end - 1].copy_from_slice(name.as_bytes());
    writer.write_all(&header[..end + padding(end as u64)])?;
    Ok(())
}

fn read_exact(reader: &mut impl Read, bytes: &mut [u8]) -> Result<(), ArchiveError> {
    reader.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            ArchiveError::Invalid("truncated newc archive")
        } else {
            error.into()
        }
    })
}

fn copy_exact(
    reader: &mut impl Read,
    writer: &mut impl Write,
    size: u64,
) -> Result<(), ArchiveError> {
    if io::copy(&mut reader.take(size), writer)? != size {
        return Err(ArchiveError::Invalid("truncated archive member data"));
    }
    Ok(())
}

fn padding(size: u64) -> usize {
    (size.wrapping_neg() & 3) as usize
}

fn read_padding(reader: &mut impl Read, size: u64) -> Result<(), ArchiveError> {
    let mut bytes = [0; 3];
    read_exact(reader, &mut bytes[..padding(size)])?;
    if bytes != [0; 3] {
        return Err(ArchiveError::Invalid("invalid newc alignment padding"));
    }
    Ok(())
}

fn read_tail(reader: &mut impl Read) -> Result<(), ArchiveError> {
    // srcstore ends at the trailer; traditional newc writers may pad to 512 bytes.
    let mut tail = [0; 512];
    let mut used = 0;
    loop {
        match reader.read(&mut tail[used..]) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if tail[used..used + n].iter().any(|&byte| byte != 0) {
                    return Err(ArchiveError::Invalid("unexpected data after newc trailer"));
                }
                used += n;
                if used == tail.len() {
                    return Err(ArchiveError::Invalid("excess padding after newc trailer"));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as disk;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LIMITS: ArchiveLimits = ArchiveLimits {
        bytes: 1024 * 1024,
        files: 10,
        allow_old: false,
    };
    const SRCSTORE_TRAILER: &[u8] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0";

    struct Staging(PathBuf);

    impl Staging {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let base = std::env::temp_dir();
            loop {
                let path = base.join(format!(
                    "obsr-archive-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match disk::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("create archive test staging: {error}"),
                }
            }
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Staging {
        fn drop(&mut self) {
            let _ = disk::remove_dir_all(&self.0);
        }
    }

    fn member(out: &mut Vec<u8>, name: &str, mode: u32, links: u32, data: &[u8]) {
        let size = data.len();
        let name_len = name.len() + 1;
        write!(
            out,
            "07070100000000{mode:08x}0000000000000000{links:08x}00000000{size:08x}00000000000000000000000000000000{name_len:08x}00000000{name}\0"
        )
        .expect("encode fixture header");
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }

    #[test]
    fn round_trip_binary_empty_and_historical_files() {
        let from = Staging::new();
        let into = Staging::new();
        let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let name = "résumé with spaces";
        disk::write(from.path().join(name), &data).expect("write source file");
        disk::write(from.path().join("empty"), []).expect("write empty source file");
        disk::create_dir(from.path().join(OLD_DIR)).expect("create history directory");
        let old = from.path().join(OLD_DIR).join(name);
        disk::write(&old, b"previous").expect("write old source file");
        let old_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_705_198_208);
        File::open(old)
            .expect("open old source file")
            .set_times(FileTimes::new().set_modified(old_mtime))
            .expect("set old source mtime");
        let limits = ArchiveLimits {
            bytes: data.len() as u64 + 8,
            files: 3,
            allow_old: true,
        };
        let mut archive = Vec::new();
        pack(from.path(), &mut archive, limits).expect("pack staging tree");
        extract(&archive[..], into.path(), limits).expect("extract staging tree");
        assert_eq!(
            disk::read(into.path().join(name)).expect("read source"),
            data
        );
        assert!(
            disk::read(into.path().join("empty"))
                .expect("read empty file")
                .is_empty()
        );
        let old = into.path().join(OLD_DIR).join(name);
        assert_eq!(disk::read(&old).expect("read old source"), b"previous");
        let metadata = disk::metadata(old).expect("old metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o444);
        assert_eq!(metadata.modified().expect("old mtime"), old_mtime);
    }

    #[test]
    fn reads_srcstore_header_without_explicit_old_directory() {
        // A srcstore member has inode zero, real mtime, and implicit parent .old.
        let mut archive = b"07070100000000000081a400000000000000000000000165ab428000000001000000000000000000000000000000000000002200000000.old/_service:set_version:version\0\
            7\0\0\0"
            .to_vec();
        archive.extend_from_slice(SRCSTORE_TRAILER);
        let into = Staging::new();
        assert!(matches!(
            extract(&archive[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        let limits = ArchiveLimits {
            allow_old: true,
            ..LIMITS
        };
        extract(&archive[..], into.path(), limits).expect("extract srcstore archive");
        let old = into.path().join(".old/_service:set_version:version");
        assert_eq!(disk::read(&old).expect("read hint"), b"7");
        assert_eq!(
            disk::metadata(old)
                .expect("old metadata")
                .modified()
                .expect("srcstore mtime"),
            SystemTime::UNIX_EPOCH + Duration::from_secs(0x65ab4280)
        );
    }

    #[test]
    fn checks_srcstore_extended_size_before_creating_file() {
        let into = Staging::new();
        let mut archive = Vec::new();
        member(&mut archive, "large", 0o100644, 1, b"");
        archive[54..62].copy_from_slice(b"ffffffff");
        archive[78..86].copy_from_slice(b"00000001");
        assert!(matches!(
            extract(&archive[..], into.path(), LIMITS),
            Err(ArchiveError::Limit(_))
        ));
        assert!(!into.path().join("large").exists());
    }

    #[test]
    fn rejects_unsafe_names_member_types_and_link_counts() {
        let into = Staging::new();
        let limits = ArchiveLimits {
            allow_old: true,
            ..LIMITS
        };
        for name in [
            "..",
            "../escape",
            "/absolute",
            "./file",
            "dir/file",
            "file\0suffix",
            ".old/..",
            ".old/sub/file",
        ] {
            let mut archive = Vec::new();
            member(&mut archive, name, 0o100644, 1, b"");
            archive.extend_from_slice(SRCSTORE_TRAILER);
            assert!(
                matches!(
                    extract(&archive[..], into.path(), limits),
                    Err(ArchiveError::Invalid(_))
                ),
                "accepted {name:?}"
            );
        }
        for (mode, links) in [(0o120777, 1), (0o010644, 1), (0o040755, 1), (0o100644, 2)] {
            let mut archive = Vec::new();
            member(&mut archive, "file", mode, links, b"");
            archive.extend_from_slice(SRCSTORE_TRAILER);
            assert!(matches!(
                extract(&archive[..], into.path(), limits),
                Err(ArchiveError::Invalid(_))
            ));
        }
        assert!(!into.path().join("file").exists());
    }

    #[test]
    fn rejects_duplicate_and_does_not_overwrite_through_links() {
        let into = Staging::new();
        let outside = Staging::new();
        let mut archive = Vec::new();
        member(&mut archive, "file", 0o100644, 1, b"first");
        member(&mut archive, "file", 0o100644, 1, b"second");
        archive.extend_from_slice(SRCSTORE_TRAILER);
        assert!(matches!(
            extract(&archive[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        assert_eq!(
            disk::read(into.path().join("file")).expect("first member"),
            b"first"
        );
        let outside_file = outside.path().join("file");
        disk::write(&outside_file, b"outside").expect("write outside file");
        disk::remove_file(into.path().join("file")).expect("remove first member");
        symlink(&outside_file, into.path().join("file")).expect("symlink to outside file");
        assert!(matches!(
            extract(&archive[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        assert_eq!(disk::read(&outside_file).expect("outside file"), b"outside");

        let limits = ArchiveLimits {
            allow_old: true,
            ..LIMITS
        };
        symlink(outside.path(), into.path().join(OLD_DIR)).expect("symlink historical directory");
        archive.clear();
        member(&mut archive, ".old/new", 0o100644, 1, b"not outside");
        archive.extend_from_slice(SRCSTORE_TRAILER);
        assert!(matches!(
            extract(&archive[..], into.path(), limits),
            Err(ArchiveError::Invalid(_))
        ));
        assert!(!outside.path().join("new").exists());
    }

    #[test]
    fn applies_count_and_aggregate_byte_limits_in_both_directions() {
        let from = Staging::new();
        disk::write(from.path().join("first"), b"abc").expect("write first file");
        disk::write(from.path().join("second"), b"def").expect("write second file");
        let mut archive = Vec::new();
        pack(from.path(), &mut archive, LIMITS).expect("pack two files");
        let byte_limit = ArchiveLimits { bytes: 5, ..LIMITS };
        let file_limit = ArchiveLimits { files: 1, ..LIMITS };
        for limits in [byte_limit, file_limit] {
            let into = Staging::new();
            assert!(matches!(
                pack(from.path(), io::sink(), limits),
                Err(ArchiveError::Limit(_))
            ));
            assert!(matches!(
                extract(&archive[..], into.path(), limits),
                Err(ArchiveError::Limit(_))
            ));
        }
    }

    #[test]
    fn zero_limits_allow_empty_transfer() {
        let from = Staging::new();
        let into = Staging::new();
        let limits = ArchiveLimits {
            bytes: 0,
            files: 0,
            ..LIMITS
        };
        let mut archive = Vec::new();
        pack(from.path(), &mut archive, limits).expect("pack empty staging directory");
        extract(&archive[..], into.path(), limits).expect("extract empty staging directory");
        disk::write(from.path().join("empty"), []).expect("write empty file");
        assert!(matches!(
            pack(from.path(), io::sink(), limits),
            Err(ArchiveError::Limit(_))
        ));
    }

    #[test]
    fn pack_rejects_symlinks_hardlinks_special_files_and_nested_directories() {
        let from = Staging::new();
        let outside = Staging::new();
        let outside_file = outside.path().join("file");
        let entry = from.path().join("entry");
        disk::write(&outside_file, b"contents").expect("write outside file");
        symlink(&outside_file, &entry).expect("make symlink");
        assert!(matches!(
            regular_file(&entry),
            Err(ArchiveError::Invalid(_))
        ));
        assert!(matches!(
            pack(from.path(), io::sink(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        disk::remove_file(&entry).expect("unlink symlink");

        disk::hard_link(&outside_file, &entry).expect("make hardlink");
        assert!(matches!(
            regular_file(&entry),
            Err(ArchiveError::Invalid(_))
        ));
        assert!(matches!(
            pack(from.path(), io::sink(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        disk::remove_file(&entry).expect("unlink hardlink");

        let socket = UnixListener::bind(&entry).expect("bind Unix socket");
        assert!(matches!(
            pack(from.path(), io::sink(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        drop(socket);
        disk::remove_file(&entry).expect("unlink socket");

        disk::create_dir(&entry).expect("make subdirectory");
        assert!(matches!(
            pack(from.path(), io::sink(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        symlink(outside.path(), entry.join("outside")).expect("symlink parent");
        assert!(matches!(
            regular_file(&entry.join("outside/file")),
            Err(ArchiveError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_truncation_bad_padding_and_content_after_trailer() {
        let mut archive = Vec::new();
        member(&mut archive, "file", 0o100644, 1, b"abc");
        let member_end = archive.len();
        archive.extend_from_slice(SRCSTORE_TRAILER);
        for truncated in [
            &archive[..8],
            &archive[..member_end - 2],
            &archive[..member_end],
        ] {
            let into = Staging::new();
            assert!(matches!(
                extract(truncated, into.path(), LIMITS),
                Err(ArchiveError::Invalid(_))
            ));
        }
        archive[member_end - 1] = 1;
        let into = Staging::new();
        assert!(matches!(
            extract(&archive[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));

        let mut block = SRCSTORE_TRAILER.to_vec();
        block.resize(512, 0);
        let into = Staging::new();
        extract(&block[..], into.path(), LIMITS).expect("standard block padding");
        block[511] = 1;
        assert!(matches!(
            extract(&block[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
        block.resize(SRCSTORE_TRAILER.len() + 512, 0);
        block[511] = 0;
        assert!(matches!(
            extract(&block[..], into.path(), LIMITS),
            Err(ArchiveError::Invalid(_))
        ));
    }

    #[test]
    fn missing_directory_is_an_io_error() {
        let from = Staging::new();
        assert!(matches!(
            pack(&from.path().join("missing"), io::sink(), LIMITS),
            Err(ArchiveError::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
    }
}
