// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::FileExt as _,
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Serialize;

const INPUT_LIMIT: u64 = 512 * 1024 * 1024;
const EXPANDED_LIMIT: u64 = 1024 * 1024 * 1024;
const WINDOW: usize = 32 * 1024 * 1024;
const MAX_ELF: usize = 16 * 1024 * 1024;
const MAX_BUILTIN_LIST: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 131_072;
const MAX_INDEX_BYTES: usize = 24 * 1024 * 1024;
const MAX_SEGMENTS: usize = 1024;
const MAX_PATH: usize = 4096;
const MAX_LINKS: usize = 40;
const MAX_NEEDED: usize = 128;
const MAX_OBJECTS: usize = 256;
const BUFFER: usize = 32 * 1024;

#[derive(Debug, Serialize)]
pub(super) struct EarlyTools {
    #[serde(skip)]
    pub(super) needs_modprobe: bool,
    pub(super) modprobe: Option<String>,
    pub(super) mkfs_ext4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) modprobe_loader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mkfs_ext4_loader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mkfs_ext4_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tool_library_path: Option<String>,
}

impl Default for EarlyTools {
    fn default() -> Self {
        Self {
            needs_modprobe: true,
            modprobe: None,
            mkfs_ext4: None,
            modprobe_loader: None,
            mkfs_ext4_loader: None,
            mkfs_ext4_config: None,
            tool_library_path: None,
        }
    }
}

pub(super) fn inspect(initrd: &File, fresh_root: bool) -> Result<EarlyTools> {
    let input = Positional {
        file: initrd,
        offset: 0,
    };
    let index = read_initramfs(input).context("index project initramfs")?;
    let needs_modprobe = index.needs_modprobe();
    Ok(EarlyTools {
        needs_modprobe,
        modprobe: if needs_modprobe {
            index.tool("modprobe")?
        } else {
            None
        },
        mkfs_ext4: if fresh_root {
            index.tool("mkfs.ext4")?
        } else {
            None
        },
        ..EarlyTools::default()
    })
}

struct Positional<'a> {
    file: &'a File,
    offset: u64,
}

impl Read for Positional<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = out
            .len()
            .min((INPUT_LIMIT + 1).saturating_sub(self.offset) as usize);
        let n = self.file.read_at(&mut out[..len], self.offset)?;
        self.offset += n as u64;
        if self.offset > INPUT_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "project initramfs exceeds compressed input limit",
            ));
        }
        Ok(n)
    }
}

struct Budget {
    expanded: u64,
    index: usize,
    segments: usize,
}

impl Budget {
    fn expand(&mut self, n: usize) -> Result<()> {
        self.expanded = self
            .expanded
            .checked_sub(n as u64)
            .context("project initramfs exceeds expanded size limit")?;
        Ok(())
    }

    fn index(&mut self, n: usize) -> Result<()> {
        self.index = self
            .index
            .checked_sub(n)
            .context("project initramfs path and ELF metadata exceed index limit")?;
        Ok(())
    }

    fn segment(&mut self) -> Result<()> {
        self.segments = self
            .segments
            .checked_sub(1)
            .context("too many project initramfs segments")?;
        Ok(())
    }
}

#[derive(Debug)]
enum Entry {
    Directory,
    File(usize),
    Symlink(Box<str>),
    Special,
}

#[derive(Debug)]
struct FileEntry {
    mode: u32,
    image: Option<Elf>,
    boot_drivers_builtin: bool,
}

#[derive(Debug, Default)]
struct Index {
    entries: HashMap<Box<str>, Entry>,
    files: Vec<FileEntry>,
}

struct Scanner {
    index: Index,
    budget: Budget,
    links: HashMap<(u32, u32, u32), usize>,
    captured: Vec<u8>,
    data: [u8; BUFFER],
}

fn read_initramfs(input: impl Read) -> Result<Index> {
    let mut input = Counted::new(BufReader::with_capacity(BUFFER, input));
    let mut scanner = Scanner {
        index: Index::default(),
        budget: Budget {
            expanded: EXPANDED_LIMIT,
            index: MAX_INDEX_BYTES,
            segments: MAX_SEGMENTS,
        },
        links: HashMap::new(),
        captured: Vec::new(),
        data: [0; BUFFER],
    };
    let mut have_archive = false;
    while let Some(kind) = next_segment(&mut input, &mut scanner.budget)? {
        match kind {
            b'0' => scanner.archive(&mut input)?,
            0x1f => {
                scanner.compressed(flate2::bufread::GzDecoder::new(&mut input))?;
            }
            b'B' => {
                scanner.compressed(bzip2::bufread::BzDecoder::new(&mut input))?;
            }
            0xfd => {
                scanner.compressed(lzma_rust2::XzReader::new_mem_limit(
                    &mut input,
                    false,
                    (WINDOW / 1024) as u32,
                ))?;
            }
            0x28 => {
                let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    &mut input,
                    WINDOW as _,
                )?;
                let size = scanner.compressed(&mut decoder)?;
                let declared = decoder.decoder.content_size();
                ensure!(
                    declared == 0 || declared == size,
                    "zstd initramfs size mismatch"
                );
                if let Some(expected) = decoder.decoder.get_checksum_from_data() {
                    ensure!(
                        decoder.decoder.get_calculated_checksum() == Some(expected),
                        "zstd initramfs checksum mismatch"
                    );
                }
            }
            _ => bail!("unsupported project initramfs segment magic: {kind:#04x}"),
        }
        have_archive = true;
    }
    ensure!(have_archive, "project initramfs contains no archive");
    Ok(scanner.index)
}

struct Counted<R> {
    inner: R,
    offset: u64,
}

impl<R> Counted<R> {
    fn new(inner: R) -> Self {
        Self { inner, offset: 0 }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        self.offset += n as u64;
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Counted<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.inner.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        self.inner.consume(n);
        self.offset += n as u64;
    }
}

fn next_segment(input: &mut impl BufRead, budget: &mut Budget) -> Result<Option<u8>> {
    loop {
        let bytes = input.fill_buf()?;
        let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        if zeros == 0 {
            return Ok(bytes.first().copied());
        }
        budget.expand(zeros)?;
        input.consume(zeros);
    }
}

impl Scanner {
    fn compressed(&mut self, input: impl Read) -> Result<u64> {
        self.budget.segment()?;
        let mut input = Counted::new(BufReader::with_capacity(BUFFER, input));
        let mut have_archive = false;
        while let Some(kind) = next_segment(&mut input, &mut self.budget)? {
            ensure!(
                kind == b'0',
                "compressed initramfs does not contain newc/crc"
            );
            self.archive(&mut input)?;
            have_archive = true;
        }
        ensure!(have_archive, "empty compressed initramfs segment");
        Ok(input.offset)
    }

    fn archive(&mut self, input: &mut Counted<impl BufRead>) -> Result<()> {
        self.budget.segment()?;
        ensure!(
            input.offset.is_multiple_of(4),
            "unaligned initramfs archive"
        );
        let mut name = [0; MAX_PATH];
        loop {
            let mut header = [0; 110];
            self.budget.expand(header.len())?;
            input
                .read_exact(&mut header)
                .context("truncated newc header")?;
            let crc = match &header[..6] {
                b"070701" => false,
                b"070702" => true,
                _ => bail!("unsupported initramfs cpio magic"),
            };
            let mut fields = [0; 13];
            for (field, raw) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
                ensure!(raw.iter().all(u8::is_ascii_hexdigit), "invalid newc field");
                *field = u32::from_str_radix(std::str::from_utf8(raw)?, 16)?;
            }
            let [
                inode,
                mode,
                _,
                _,
                nlink,
                _,
                size,
                major,
                minor,
                _,
                _,
                len,
                checksum,
            ] = fields;
            let (len, size) = (len as usize, size as usize);
            ensure!(
                (1..=MAX_PATH).contains(&len) && (crc || checksum == 0),
                "invalid newc name size or checksum"
            );
            self.budget.expand(len + pad(header.len() + len))?;
            input.read_exact(&mut name[..len])?;
            zero_padding(input, pad(header.len() + len))?;
            ensure!(name[len - 1] == 0, "unterminated initramfs path");
            let end = name[..len]
                .iter()
                .rposition(|&b| b != 0)
                .map_or(0, |i| i + 1);
            let path = &name[..end];
            if path == b"TRAILER!!!" {
                ensure!(size == 0 && checksum == 0, "invalid initramfs trailer");
                self.links.clear();
                return Ok(());
            }
            let path = archive_path(path)?;
            ensure!(
                self.index.entries.len() < MAX_ENTRIES,
                "too many initramfs entries"
            );
            ensure!(
                !self.index.entries.contains_key(path),
                "duplicate initramfs entry /{path}"
            );
            if let Some((parent, _)) = path.rsplit_once('/') {
                ensure!(
                    matches!(self.index.entries.get(parent), Some(Entry::Directory)),
                    "initramfs entry /{path} lacks a preceding real parent directory"
                );
            }
            self.budget.index(path.len())?;
            self.budget.expand(size + pad(size))?;
            let entry = match mode & 0o170000 {
                0o040000 if size == 0 && checksum == 0 => Entry::Directory,
                0o100000 if nlink != 0 => {
                    let id = if nlink == 1 {
                        self.index.new_file(mode)
                    } else if let Some(&id) = self.links.get(&(major, minor, inode)) {
                        id
                    } else {
                        let id = self.index.new_file(mode);
                        self.links.insert((major, minor, inode), id);
                        id
                    };
                    let builtin_inventory = nlink == 1
                        && module_path(path).is_some_and(|(_, _, name)| name == "modules.builtin");
                    let (image, boot_drivers_builtin) = self
                        .regular(input, size, crc, checksum, builtin_inventory)
                        .with_context(|| format!("read initramfs file /{path}"))?;
                    let file = &mut self.index.files[id];
                    file.mode = mode;
                    if size != 0 {
                        file.image = image;
                        file.boot_drivers_builtin = boot_drivers_builtin;
                    }
                    Entry::File(id)
                }
                0o120000 if (1..MAX_PATH).contains(&size) => {
                    self.budget.index(size)?;
                    let target = &mut self.data[..size];
                    input.read_exact(target)?;
                    check_sum(sum(0, target), checksum, crc)?;
                    let target = std::str::from_utf8(target)?;
                    ensure!(
                        target.bytes().all(|b| !b.is_ascii_control())
                            && target.split('/').all(|component| component.len() <= 255),
                        "invalid initramfs symlink target for /{path}"
                    );
                    Entry::Symlink(target.into())
                }
                0o010000 | 0o020000 | 0o060000 | 0o140000 if size == 0 && checksum == 0 => {
                    Entry::Special
                }
                _ => bail!("invalid initramfs entry type or size for /{path}"),
            };
            ensure!(
                !path.is_empty() || matches!(entry, Entry::Directory),
                "initramfs root is not a directory"
            );
            self.index.entries.insert(path.into(), entry);
            zero_padding(input, pad(size))?;
            // The kernel allows a cpio archive without a trailer. The next
            // non-newc segment, padding or EOF terminates that archive.
            if input.fill_buf()?.first() != Some(&b'0') {
                return Ok(());
            }
        }
    }

    fn regular(
        &mut self,
        input: &mut impl Read,
        size: usize,
        crc: bool,
        expected_sum: u32,
        builtin_inventory: bool,
    ) -> Result<(Option<Elf>, bool)> {
        let head = size.min(64);
        input.read_exact(&mut self.data[..head])?;
        let mut checksum = if crc { sum(0, &self.data[..head]) } else { 0 };
        let capture_elf = (64..=MAX_ELF).contains(&size)
            && &self.data[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(le16(&self.data, 16), 2 | 3);
        let capture_builtins = builtin_inventory && (1..=MAX_BUILTIN_LIST).contains(&size);
        if capture_elf || capture_builtins {
            if self.captured.len() < size {
                self.captured.resize(size, 0);
            }
            self.captured[..head].copy_from_slice(&self.data[..head]);
            input.read_exact(&mut self.captured[head..size])?;
            if crc {
                checksum = sum(checksum, &self.captured[head..size]);
            }
        } else {
            let mut left = size - head;
            while left != 0 {
                let n = left.min(self.data.len());
                input.read_exact(&mut self.data[..n])?;
                if crc {
                    checksum = sum(checksum, &self.data[..n]);
                }
                left -= n;
            }
        }
        check_sum(checksum, expected_sum, crc)?;
        let image = if capture_elf {
            Elf::parse(&self.captured[..size]).ok()
        } else {
            None
        };
        if let Some(image) = &image {
            self.budget.index(image.metadata_bytes())?;
        }
        Ok((
            image,
            capture_builtins && boot_drivers_builtin(&self.captured[..size]),
        ))
    }
}

const fn pad(n: usize) -> usize {
    (4 - n % 4) % 4
}

fn zero_padding(input: &mut impl Read, n: usize) -> Result<()> {
    let mut bytes = [0; 3];
    input.read_exact(&mut bytes[..n])?;
    ensure!(bytes == [0; 3], "nonzero initramfs alignment padding");
    Ok(())
}

fn sum(start: u32, bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(start, |sum, &byte| sum.wrapping_add(u32::from(byte)))
}

fn check_sum(actual: u32, expected: u32, crc: bool) -> Result<()> {
    ensure!(!crc || actual == expected, "initramfs CRC mismatch");
    Ok(())
}

fn reserved(path: &str) -> bool {
    path == "obsr" || path.starts_with("obsr/")
}

fn archive_path(raw: &[u8]) -> Result<&str> {
    let path = std::str::from_utf8(raw)?;
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_prefix("./").unwrap_or(path);
    if matches!(path, "" | ".") {
        ensure!(!raw.is_empty(), "empty initramfs path");
        return Ok("");
    }
    ensure!(
        path.split('/').all(|part| {
            part.len() <= 255
                && !matches!(part, "" | "." | "..")
                && part.bytes().all(|b| !b.is_ascii_control())
        }),
        "invalid initramfs path {path:?}"
    );
    ensure!(
        !reserved(path),
        "initramfs entry in reserved /obsr: /{path}"
    );
    Ok(path)
}

fn module_path(path: &str) -> Option<(&str, &str, &str)> {
    [("lib", "lib/modules/"), ("usr/lib", "usr/lib/modules/")]
        .into_iter()
        .find_map(|(tree, prefix)| {
            let rest = path.strip_prefix(prefix)?;
            let (release, name) = rest.split_once('/').unwrap_or((rest, ""));
            Some((tree, release, name))
        })
}

fn boot_drivers_builtin(bytes: &[u8]) -> bool {
    const DRIVERS: [&[u8]; 4] = [
        b"kernel/drivers/virtio/virtio_pci.ko",
        b"kernel/drivers/block/virtio_blk.ko",
        b"kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko",
        b"kernel/fs/ext4/ext4.ko",
    ];
    let Some(lines) = bytes.strip_suffix(b"\n") else {
        return false;
    };
    let mut found = 0u8;
    for line in lines.split(|&b| b == b'\n') {
        if line.len() >= MAX_PATH
            || !line.starts_with(b"kernel/")
            || !line.ends_with(b".ko")
            || !line.split(|&b| b == b'/').all(|part| {
                !matches!(part, b"" | b"." | b"..")
                    && part.len() <= 255
                    && part.iter().all(u8::is_ascii_graphic)
            })
        {
            return false;
        }
        if let Some(driver) = DRIVERS.iter().position(|&driver| driver == line) {
            found |= 1 << driver;
        }
    }
    found == 0b1111
}

impl Index {
    fn new_file(&mut self, mode: u32) -> usize {
        let id = self.files.len();
        self.files.push(FileEntry {
            mode,
            image: None,
            boot_drivers_builtin: false,
        });
        id
    }

    fn needs_modprobe(&self) -> bool {
        // This is an optimization, not a replacement for guest registration
        // checks. A single complete inventory is needed to omit the fallback.
        let mut release_tree = None;
        let mut all_builtin = false;
        for (path, entry) in &self.entries {
            let Some((tree, release, name)) = module_path(path) else {
                continue;
            };
            if release.bytes().any(|b| b.is_ascii_whitespace())
                || release_tree
                    .replace((tree, release))
                    .is_some_and(|previous| previous != (tree, release))
            {
                return true;
            }
            if name == "modules.builtin" {
                all_builtin = matches!(
                    entry,
                    Entry::File(id) if self.files[*id].boot_drivers_builtin
                );
            }
        }
        !all_builtin
    }

    fn resolve(&self, name: &str) -> Result<Option<(String, &Entry)>> {
        let mut pending: Vec<_> = name.trim_start_matches('/').rsplit('/').collect();
        let mut path = String::new();
        let mut hops = 0;
        let mut must_exist = false;
        while let Some(part) = pending.pop() {
            if matches!(part, "" | ".") {
                continue;
            }
            if part == ".." {
                ensure!(!path.is_empty(), "initramfs symlink escapes root: {name}");
                path.truncate(path.rfind('/').unwrap_or(0));
                continue;
            }
            let parent = path.len();
            if parent != 0 {
                path.push('/');
            }
            path.push_str(part);
            ensure!(
                path.len() < MAX_PATH,
                "initramfs symlink path too long: {name}"
            );
            ensure!(
                !reserved(&path),
                "initramfs tool resolves to reserved /obsr: {name}"
            );
            let Some(entry) = self.entries.get(path.as_str()) else {
                ensure!(!must_exist, "dangling initramfs symlink: {name} (/{path})");
                return Ok(None);
            };
            match entry {
                Entry::Symlink(target) => {
                    hops += 1;
                    ensure!(hops <= MAX_LINKS, "initramfs symlink loop: {name}");
                    must_exist |= pending.is_empty();
                    path.truncate(if target.starts_with('/') { 0 } else { parent });
                    pending.extend(target.rsplit('/'));
                }
                _ if pending.is_empty() => return Ok(Some((path, entry))),
                Entry::Directory => (),
                _ => bail!("non-directory in initramfs tool path {name}: /{path}"),
            }
        }
        bail!("initramfs tool path resolves to a directory: {name}")
    }

    fn tool(&self, basename: &str) -> Result<Option<String>> {
        for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
            let invocation = format!("{dir}/{basename}");
            let Some((path, entry)) = self.resolve(&invocation)? else {
                continue;
            };
            self.validate_runtime(&path, entry)
                .with_context(|| format!("invalid initramfs tool {invocation}"))?;
            // In particular, kmod dispatches as modprobe by the argv[0]
            // basename. Passing the resolved name instead would lose that.
            return Ok(Some(invocation));
        }
        Ok(None)
    }

    fn elf(&self, path: &str, entry: &Entry) -> Result<&Elf> {
        let Entry::File(id) = entry else {
            bail!("not a regular initramfs ELF file: /{path}");
        };
        self.files[*id]
            .image
            .as_ref()
            .with_context(|| format!("not a supported native ELF file: /{path}"))
    }

    fn executable(&self, path: &str, entry: &Entry) -> Result<&Elf> {
        let image = self.elf(path, entry)?;
        if let Entry::File(id) = entry {
            ensure!(
                self.files[*id].mode & 0o111 != 0 && image.executable,
                "initramfs ELF cannot execute: /{path}"
            );
        }
        Ok(image)
    }

    fn validate_runtime(&self, path: &str, entry: &Entry) -> Result<()> {
        let tool = self.executable(path, entry)?;
        let mut seen = HashSet::from([path.to_owned()]);
        let mut pending = vec![(path.to_owned(), tool)];
        if let Some(interpreter) = &tool.interpreter {
            let (path, entry) = self
                .resolve(interpreter)?
                .with_context(|| format!("missing initramfs ELF interpreter {interpreter}"))?;
            let loader = self.executable(&path, entry)?;
            ensure!(
                loader.shared && loader.interpreter.is_none() && seen.insert(path.clone()),
                "invalid initramfs ELF interpreter /{path}"
            );
            pending.push((path, loader));
        } else {
            ensure!(
                tool.needed.is_empty(),
                "dynamic initramfs tool has no interpreter"
            );
        }
        while let Some((requester, image)) = pending.pop() {
            for name in &image.needed {
                let (path, entry) = self.library(&requester, image, name)?;
                if !seen.insert(path.clone()) {
                    continue;
                }
                ensure!(
                    seen.len() <= MAX_OBJECTS,
                    "initramfs ELF dependency limit exceeded"
                );
                let library = self.elf(&path, entry)?;
                // The loader ignores PT_INTERP on a mapped library. glibc's
                // libc.so.6 has one so it can also be executed directly.
                ensure!(library.linkable, "invalid initramfs shared library /{path}");
                pending.push((path, library));
            }
        }
        Ok(())
    }

    fn library(&self, requester: &str, image: &Elf, name: &str) -> Result<(String, &Entry)> {
        ensure!(
            !name.contains('$'),
            "unsupported initramfs ELF dependency name {name:?}"
        );
        if name.starts_with('/') {
            return self.resolve(name)?.with_context(|| {
                format!("missing initramfs ELF dependency {name} of /{requester}")
            });
        }
        ensure!(!name.contains('/'), "relative ELF dependency {name:?}");
        let dirs = image
            .runpath
            .iter()
            .flat_map(|value| value.split(':'))
            .chain(
                (!image.no_default_lib)
                    .then_some(["/lib64", "/usr/lib64", "/lib", "/usr/lib"])
                    .into_iter()
                    .flatten(),
            );
        for directory in dirs {
            let path = format!("{directory}/{name}");
            if let Some(resolved) = self.resolve(&path)? {
                return Ok(resolved);
            }
        }
        bail!("missing initramfs ELF dependency {name} of /{requester}")
    }
}

#[derive(Debug)]
struct Elf {
    executable: bool,
    shared: bool,
    linkable: bool,
    interpreter: Option<Box<str>>,
    needed: Vec<Box<str>>,
    runpath: Option<Box<str>>,
    no_default_lib: bool,
}

impl Elf {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let machine = match std::env::consts::ARCH {
            "x86_64" => 62,
            "aarch64" => 183,
            _ => bail!("unsupported native initramfs ELF architecture"),
        };
        let count = usize::from(le16(bytes, 56));
        let table_start = le64(bytes, 32);
        ensure!(
            le16(bytes, 18) == machine
                && le32(bytes, 20) == 1
                && le16(bytes, 52) == 64
                && le16(bytes, 54) == 56
                && (1..=1024).contains(&count)
                && table_start >= 64,
            "invalid native ELF header"
        );
        let table = span(bytes, table_start, (count * 56) as u64)?;
        let entry = le64(bytes, 24);
        let mut image = Self {
            executable: false,
            shared: le16(bytes, 16) == 3,
            linkable: false,
            interpreter: None,
            needed: Vec::new(),
            runpath: None,
            no_default_lib: false,
        };
        let mut load = false;
        let mut dynamic = None;
        for header in table.as_chunks::<56>().0 {
            let offset = le64(header, 8);
            let address = le64(header, 16);
            let size = le64(header, 32);
            let memory = le64(header, 40);
            let align = le64(header, 48);
            match le32(header, 0) {
                1 => {
                    span(bytes, offset, size)?;
                    ensure!(
                        size <= memory
                            && (align <= 1
                                || (align.is_power_of_two() && offset % align == address % align)),
                        "invalid ELF load segment"
                    );
                    load |= size != 0;
                    image.executable |= le32(header, 4) & 1 != 0
                        && entry.checked_sub(address).is_some_and(|delta| delta < size);
                }
                2 => {
                    ensure!(dynamic.is_none(), "duplicate ELF dynamic segment");
                    let mapped = load_offset(table, address, size) == Some(offset);
                    ensure!(mapped, "ELF dynamic segment is not file-backed");
                    dynamic = Some(span(bytes, offset, size)?);
                }
                3 => {
                    ensure!(
                        image.interpreter.is_none() && (2..MAX_PATH as u64).contains(&size),
                        "invalid ELF interpreter segment"
                    );
                    let mut interpreter = span(bytes, offset, size)?;
                    interpreter = interpreter
                        .strip_suffix(b"\0")
                        .context("unterminated ELF interpreter")?;
                    let interpreter = elf_string(interpreter)?;
                    ensure!(interpreter.starts_with('/'), "relative ELF interpreter");
                    image.interpreter = Some(interpreter.into());
                }
                _ => (),
            }
        }
        ensure!(load, "ELF file has no loadable data");
        if let Some(dynamic) = dynamic {
            image.linkable = image.shared;
            image.dynamic(bytes, table, dynamic)?;
        }
        Ok(image)
    }

    fn dynamic(&mut self, bytes: &[u8], table: &[u8], dynamic: &[u8]) -> Result<()> {
        let (entries, tail) = dynamic.as_chunks::<16>();
        ensure!(tail.is_empty(), "misaligned ELF dynamic segment");
        let mut needed = [0; MAX_NEEDED];
        let mut count = 0;
        let (mut address, mut size, mut runpath, mut rpath) = (None, None, None, None);
        let mut terminated = false;
        for entry in entries {
            let value = le64(entry, 8);
            let slot = match le64(entry, 0) {
                0 => {
                    terminated = true;
                    break;
                }
                1 => {
                    let offset = needed.get_mut(count).context("too many ELF dependencies")?;
                    *offset = value;
                    count += 1;
                    continue;
                }
                5 => &mut address,
                10 => &mut size,
                15 => &mut rpath,
                29 => &mut runpath,
                0x6fff_fffb => {
                    self.no_default_lib = value & 0x800 != 0;
                    self.linkable &= value & 0x0800_0000 == 0;
                    continue;
                }
                // DT_FILTER, DT_AUXILIARY, DT_DEPAUDIT and DT_AUDIT introduce
                // additional loader inputs outside the DT_NEEDED graph.
                0x7fff_ffff | 0x7fff_fffd | 0x6fff_fefb | 0x6fff_fefc => {
                    bail!("unsupported ELF dynamic loader directive")
                }
                _ => continue,
            };
            ensure!(
                slot.replace(value).is_none(),
                "duplicate ELF dynamic directive"
            );
        }
        ensure!(terminated, "unterminated ELF dynamic segment");
        ensure!(
            rpath.is_none() || runpath.is_some(),
            "inherited ELF RPATH is not supported"
        );
        if count == 0 && runpath.is_none() {
            return Ok(());
        }
        let size = size.context("ELF string table size is missing")?;
        let start = address.context("ELF string table address is missing")?;
        let strings = load_offset(table, start, size)
            .context("ELF string table is not backed by loadable data")?;
        let strings = span(bytes, strings, size)?;
        let string = |offset| {
            let offset = usize::try_from(offset)?;
            let rest = strings
                .get(offset..)
                .context("ELF string offset is invalid")?;
            let end = rest
                .iter()
                .take(MAX_PATH)
                .position(|&byte| byte == 0)
                .context("unterminated ELF dynamic string")?;
            elf_string(&rest[..end])
        };
        for offset in needed[..count].iter().copied() {
            self.needed.push(string(offset)?.into());
        }
        if let Some(offset) = runpath {
            let path = string(offset)?;
            let mut dirs = path.split(':');
            ensure!(
                dirs.clone().count() <= 32
                    && dirs.all(|dir| dir.starts_with('/') && !dir.contains('$')),
                "unsupported relative or tokenized ELF RUNPATH"
            );
            self.runpath = Some(path.into());
        }
        Ok(())
    }

    fn metadata_bytes(&self) -> usize {
        self.needed
            .iter()
            .map(|name| name.len() + size_of::<Box<str>>())
            .sum::<usize>()
            + self.interpreter.as_deref().map_or(0, str::len)
            + self.runpath.as_deref().map_or(0, str::len)
    }
}

fn load_offset(table: &[u8], address: u64, size: u64) -> Option<u64> {
    table
        .as_chunks::<56>()
        .0
        .iter()
        .filter(|header| le32(*header, 0) == 1)
        .find_map(|header| {
            let relative = address.checked_sub(le64(header, 16))?;
            if relative.checked_add(size)? > le64(header, 32) {
                return None;
            }
            le64(header, 8).checked_add(relative)
        })
}

fn elf_string(raw: &[u8]) -> Result<&str> {
    let value = std::str::from_utf8(raw)?;
    ensure!(
        !value.is_empty() && value.bytes().all(|b| !b.is_ascii_control()),
        "invalid ELF dynamic string"
    );
    Ok(value)
}

fn span(bytes: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = offset.checked_add(size).context("ELF file span overflow")?;
    bytes
        .get(usize::try_from(offset)?..usize::try_from(end)?)
        .context("ELF file span is out of bounds")
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(std::array::from_fn(|index| bytes[offset + index]))
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|index| bytes[offset + index]))
}

#[cfg(test)]
mod tests {
    use std::{io::Write as _, path::PathBuf};

    use super::*;

    const DIR: u32 = 0o040755;
    const LINK: u32 = 0o120777;
    const EXE: u32 = 0o100755;
    const FILE: u32 = 0o100644;

    fn record(
        out: &mut Vec<u8>,
        path: &str,
        mode: u32,
        body: &[u8],
        crc: bool,
        hardlink: Option<u32>,
    ) {
        let magic = if crc { b"070702" } else { b"070701" };
        out.extend_from_slice(magic);
        for field in [
            hardlink.unwrap_or(0),
            mode,
            0,
            0,
            if hardlink.is_some() { 2 } else { 1 },
            0,
            body.len() as u32,
            0,
            0,
            0,
            0,
            (path.len() + 1) as u32,
            if crc { sum(0, body) } else { 0 },
        ] {
            write!(out, "{field:08x}").unwrap();
        }
        out.extend_from_slice(path.as_bytes());
        out.push(0);
        out.resize(out.len() + pad(out.len()), 0);
        out.extend_from_slice(body);
        out.resize(out.len() + pad(out.len()), 0);
    }

    fn archive(entries: &[(&str, u32, &[u8])], crc: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for &(path, mode, body) in entries {
            record(&mut out, path, mode, body, crc, None);
        }
        record(&mut out, "TRAILER!!!", 0, b"", crc, None);
        out
    }

    fn elf(shared: bool, interpreter: Option<&str>, dependencies: &[&str]) -> Vec<u8> {
        fn put(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn half(bytes: &mut [u8], offset: usize, value: u16) {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        let mut bytes = vec![0; 512];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        half(&mut bytes, 16, if shared { 3 } else { 2 });
        half(
            &mut bytes,
            18,
            match std::env::consts::ARCH {
                "x86_64" => 62,
                "aarch64" => 183,
                _ => panic!("unsupported test architecture"),
            },
        );
        bytes[20] = 1;
        put(&mut bytes, 24, 480);
        put(&mut bytes, 32, 64);
        half(&mut bytes, 52, 64);
        half(&mut bytes, 54, 56);
        half(
            &mut bytes,
            56,
            1 + u16::from(interpreter.is_some()) + u16::from(!dependencies.is_empty()),
        );
        bytes[64] = 1;
        bytes[68] = 5;
        put(&mut bytes, 96, 512);
        put(&mut bytes, 104, 512);
        let mut segment = 120;
        if let Some(interpreter) = interpreter {
            bytes[segment] = 3;
            put(&mut bytes, segment + 8, 240);
            put(&mut bytes, segment + 32, interpreter.len() as u64 + 1);
            bytes[240..240 + interpreter.len()].copy_from_slice(interpreter.as_bytes());
            segment += 56;
        }
        if !dependencies.is_empty() {
            bytes[segment] = 2;
            put(&mut bytes, segment + 8, 272);
            put(&mut bytes, segment + 16, 272);
            put(
                &mut bytes,
                segment + 32,
                (dependencies.len() as u64 + 3) * 16,
            );
            let mut string = 385;
            let mut dynamic = 272;
            for dependency in dependencies {
                put(&mut bytes, dynamic, 1);
                put(&mut bytes, dynamic + 8, (string - 384) as u64);
                bytes[string..string + dependency.len()].copy_from_slice(dependency.as_bytes());
                string += dependency.len() + 1;
                dynamic += 16;
            }
            put(&mut bytes, dynamic, 5);
            put(&mut bytes, dynamic + 8, 384);
            put(&mut bytes, dynamic + 16, 10);
            put(&mut bytes, dynamic + 24, (string - 384) as u64);
        }
        bytes
    }

    #[test]
    fn mixed_segments_verify_usr_merged_multicall_and_transitive_elf() -> Result<()> {
        // xz --check=crc32 of a newc archive consisting of just its trailer.
        const XZ: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0,
            0x24, 0x7c, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x50, 0x07, 0xda, 0x20, 0xe0, 0x00, 0x7b, 0x00, 0x1c, 0x5d, 0x00, 0x18, 0x0d, 0xdd,
            0x04, 0x63, 0x9d, 0x8a, 0x40, 0x5a, 0x31, 0xe4, 0xee, 0x77, 0x5b, 0xe2, 0xb8, 0x1f,
            0xf4, 0x39, 0xdf, 0xe2, 0xda, 0x11, 0x21, 0xd9, 0xc1, 0x6c, 0x00, 0x00, 0xd6, 0xe9,
            0xec, 0x35, 0x00, 0x01, 0x3c, 0x7c, 0xc3, 0xf1, 0xc6, 0x0a, 0x90, 0x42, 0x99, 0x0d,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
        ];
        let mut bytes = archive(
            &[
                ("usr", DIR, b""),
                ("usr/bin", DIR, b""),
                ("usr/sbin", DIR, b""),
                ("usr/lib64", DIR, b""),
                ("sbin", LINK, b"usr/sbin"),
                ("lib64", LINK, b"usr/lib64"),
                ("dev", DIR, b""),
                ("dev/console", 0o020600, b""),
            ],
            true,
        );
        let kmod = elf(true, Some("/lib64/ld.so"), &["libfirst.so"]);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&archive(
            &[
                ("usr/bin/kmod", EXE, &kmod),
                ("usr/sbin/modprobe", LINK, b"../bin/kmod"),
            ],
            false,
        ))?;
        bytes.extend(gzip.finish()?);
        bytes.extend_from_slice(&[0; 7]);
        bytes.extend_from_slice(XZ);
        let loader = elf(true, None, &[]);
        let lib = elf(true, Some("/lib64/ld.so"), &["libsecond.so"]);
        let mut bzip2 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bzip2.write_all(&archive(
            &[
                ("usr/lib64/ld.so", EXE, &loader),
                ("usr/lib64/libfirst.so", FILE, &lib),
            ],
            false,
        ))?;
        bytes.extend(bzip2.finish()?);
        let index = read_initramfs(bytes.as_slice())?;
        assert!(format!("{:#}", index.tool("modprobe").unwrap_err()).contains("libsecond.so"));
        let lib = elf(true, None, &["libfirst.so"]);
        bytes.extend(ruzstd::encoding::compress_to_vec(
            archive(&[("usr/lib64/libsecond.so", FILE, &lib)], false).as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        ));
        let index = read_initramfs(bytes.as_slice())?;
        assert_eq!(
            index.tool("modprobe")?.as_deref(),
            Some("/usr/sbin/modprobe")
        );
        Ok(())
    }

    #[test]
    fn archive_rejects_ambiguous_paths_and_malformed_segments() {
        let bad_entries = [
            vec![("sbin", DIR, &[][..]), ("./sbin", DIR, &[][..])],
            vec![("/obsr", DIR, &[][..])],
            vec![
                ("alias", LINK, &b"/obsr"[..]),
                ("alias/runner", EXE, &[][..]),
            ],
            vec![("etc", DIR, &[][..]), ("etc/../obsr", DIR, &[][..])],
        ];
        for entries in bad_entries {
            assert!(read_initramfs(archive(&entries, false).as_slice()).is_err());
        }
        let mut invalid = archive(&[("file", FILE, b"data")], true);
        invalid[116] ^= 1;
        assert!(format!("{:#}", read_initramfs(invalid.as_slice()).unwrap_err()).contains("CRC"));
        let mut oversized = archive(&[("file", FILE, b"data")], false);
        oversized[54..62].copy_from_slice(b"ffffffff");
        assert!(
            format!("{:#}", read_initramfs(oversized.as_slice()).unwrap_err())
                .contains("expanded size limit")
        );
        let mut valid = archive(&[], false);
        valid.push(b'!');
        assert!(read_initramfs(valid.as_slice()).is_err());
        assert!(read_initramfs(&valid[..valid.len() - 4]).is_err());
        assert!(read_initramfs(&b"\0\0\0"[..]).is_err());
    }

    #[test]
    fn existing_unusable_tools_are_not_reported_missing() -> Result<()> {
        for (mode, body) in [
            (LINK, &b"absent"[..]),
            (LINK, &b"modprobe"[..]),
            (LINK, &b"/obsr/modprobe"[..]),
            (EXE, &b"#!/bin/sh\n"[..]),
            (DIR, &[][..]),
        ] {
            let bytes = archive(&[("sbin", DIR, b""), ("sbin/modprobe", mode, body)], false);
            assert!(read_initramfs(bytes.as_slice())?.tool("modprobe").is_err());
        }
        let bytes = archive(
            &[
                ("sbin", LINK, b"usr/sbin"),
                ("usr", DIR, b""),
                ("usr/sbin", DIR, b""),
            ],
            false,
        );
        assert!(
            read_initramfs(bytes.as_slice())?
                .tool("modprobe")?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn hardlink_body_and_fresh_root_selection_use_pinned_file() -> Result<()> {
        let mut bytes = archive(&[("sbin", DIR, b""), ("bin", DIR, b"")], false);
        record(&mut bytes, "sbin/modprobe", EXE, b"", false, Some(7));
        record(
            &mut bytes,
            "bin/kmod",
            EXE,
            &elf(false, None, &[]),
            false,
            Some(7),
        );
        record(&mut bytes, "sbin/mkfs.ext4", EXE, b"not ELF", false, None);
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        let tools = inspect(&file, false)?;
        assert_eq!(tools.modprobe.as_deref(), Some("/sbin/modprobe"));
        assert!(tools.mkfs_ext4.is_none());
        assert!(format!("{:#}", inspect(&file, true).unwrap_err()).contains("/sbin/mkfs.ext4"));
        Ok(())
    }

    #[test]
    fn only_a_complete_unambiguous_builtin_inventory_skips_modprobe() -> Result<()> {
        const PARTIAL: &[u8] = concat!(
            "kernel/drivers/virtio/virtio_pci.ko\n",
            "kernel/drivers/block/virtio_blk.ko\n",
            "kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko\n",
        )
        .as_bytes();
        let mut complete = PARTIAL.to_vec();
        complete.extend_from_slice(b"kernel/fs/ext4/ext4.ko\n");
        for (inventory, extra_release, needs_modprobe) in [
            (complete.as_slice(), false, false),
            (PARTIAL, false, true),
            (complete.as_slice(), true, true),
        ] {
            let mut entries: Vec<(&str, u32, &[u8])> = vec![
                ("usr", DIR, b""),
                ("usr/lib", DIR, b""),
                ("usr/lib/modules", DIR, b""),
                ("usr/lib/modules/6.12", DIR, b""),
                ("usr/lib/modules/6.12/modules.builtin", FILE, inventory),
                ("lib", LINK, b"usr/lib"),
                ("sbin", DIR, b""),
                ("sbin/modprobe", EXE, b"not ELF"),
            ];
            if extra_release {
                entries.push(("usr/lib/modules/6.13", DIR, b""));
            }
            let mut file = tempfile::tempfile()?;
            file.write_all(&archive(&entries, true))?;
            if needs_modprobe {
                let error = inspect(&file, false).unwrap_err();
                assert!(format!("{error:#}").contains("/sbin/modprobe"));
            } else {
                let tools = inspect(&file, false)?;
                assert!(!tools.needs_modprobe);
                assert!(tools.modprobe.is_none());
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires stock Leap 16 .build.initrd.kvm via OBSR_TEST_PROJECT_INITRD"]
    fn inspect_stock_leap_initrd() -> Result<()> {
        let path = std::env::var_os("OBSR_TEST_PROJECT_INITRD")
            .context("OBSR_TEST_PROJECT_INITRD is required")?;
        let tools = inspect(&File::open(PathBuf::from(path))?, true)?;
        assert!(tools.needs_modprobe);
        assert!(matches!(
            tools.modprobe.as_deref(),
            Some("/usr/sbin/modprobe" | "/sbin/modprobe")
        ));
        assert!(tools.mkfs_ext4.is_none());
        Ok(())
    }
}
