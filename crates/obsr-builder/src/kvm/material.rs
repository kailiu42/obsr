// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::FileExt as _,
    rc::Rc,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::{PROTOCOL_MINOR, v1::Nevra};
use rpm::{CompressionType, IndexTag};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    initrd,
    overlay::{Archive, safe_path},
};
use crate::{core::TrustedProfile, runtime::read_boot_rpm};

/// Largest allowed append, including alignment before the newc archive.
pub const BOOT_MATERIAL_MAX_BYTES: u64 = 32 * 1024 * 1024;
const MATERIAL_MEMORY: u64 = 32 * 1024 * 1024;
const RPM_INPUT: u64 = 128 * 1024 * 1024;
const RPM_EXPANSION: u64 = 256 * 1024 * 1024;
const RPM_HEADER: u64 = 8 * 1024 * 1024;
const RPM_INDEX_BYTES: u64 = 64 * 1024 * 1024;
const RPM_WINDOW: u64 = 32 * 1024 * 1024;
const MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const SMALL_FILE_BYTES: u64 = 4096;
const MAX_CANDIDATES: usize = 512;
const MAX_INDEX_PATHS: usize = 8192;
const MAX_MEMBERS: usize = 65_536;
const MAX_RETAINED_PATHS: usize = 2048;
const MAX_NEEDED: usize = 128;
const BLOCK: usize = 32 * 1024;
const AGENT_PACKAGE: &str = "obsr-guest-agent";
const AGENT_PAYLOAD: &str = "usr/lib/obsr/obsr-guest-agent";
const AGENT_PROTOCOL: &str = "usr/lib/obsr/obsr-guest-agent.protocol.json";
const LIB_DIRS: [&str; 4] = ["usr/lib64", "lib64", "usr/lib", "lib"];
const PRIVATE_LIBS: &str = "obsr/tools/lib";
const PRIVATE_ROOT: &str = "obsr/tools/root";
const MKFS_CONFIG: [&str; 2] = ["etc/mke2fs.conf", "usr/etc/mke2fs.conf"];

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootRpm {
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) release: Option<String>,
    pub(super) epoch: Option<String>,
    pub(super) arch: Option<String>,
    pub(super) offset: u64,
    pub(super) len: u64,
    pub(super) sha256: [u8; 32],
}

impl BootRpm {
    fn validate(&self, arch: &str, allow_noarch: bool) -> Result<()> {
        ensure!(
            self.arch.as_deref() == Some(arch)
                || (allow_noarch && self.arch.as_deref() == Some("noarch")),
            "boot RPM {} does not match native ISA",
            self.name
        );
        ensure!(self.len != 0, "empty boot RPM: {}", self.name);
        self.offset
            .checked_add(self.len)
            .context("boot RPM object range overflow")?;
        Ok(())
    }

    fn nevra(&self) -> Nevra {
        Nevra {
            name: self.name.clone(),
            version: self.version.clone(),
            release: self.release.clone(),
            epoch: self.epoch.clone(),
            arch: self.arch.clone(),
        }
    }

    fn storage(&self, cause: &'static str) -> MaterialStorageError {
        MaterialStorageError {
            object: hex::encode(self.sha256),
            cause,
        }
    }

    fn range<'a>(&self, objects: &'a File, failed: &'a Cell<bool>) -> ObjectRange<'a> {
        ObjectRange {
            objects,
            offset: self.offset,
            remaining: self.len,
            failed,
        }
    }

    fn verify(&self, objects: &File) -> Result<()> {
        let mut hash = Sha256::new();
        let mut block = [0; BLOCK];
        let mut pos = 0;
        while pos < self.len {
            let n = (self.len - pos).min(BLOCK as u64) as usize;
            objects
                .read_exact_at(&mut block[..n], self.offset + pos)
                .map_err(|_| self.storage("unable to read frozen object range"))?;
            hash.update(&block[..n]);
            pos += n as u64;
        }
        if <[u8; 32]>::from(hash.finalize()) != self.sha256 {
            return Err(self.storage("SHA-256 mismatch").into());
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MaterialIdentity {
    pub(super) agent_sha256: [u8; 32],
    pub(super) overlay_sha256: [u8; 32],
    pub(super) profile_sha256: [u8; 32],
    pub(super) tool_closure_sha256: [u8; 32],
    pub(super) protocol_minor: u32,
    pub(super) agent_rpm_sha256: Option<[u8; 32]>,
    pub(super) overlay_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("boot material object {object}: {cause}")]
pub(super) struct MaterialStorageError {
    object: String,
    cause: &'static str,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid embedded guest agent")]
pub(super) struct MaterialHostError(#[source] anyhow::Error);

pub(super) use super::overlay::OutputError as MaterialOutputError;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolRange {
    min: u32,
    max: u32,
}

#[derive(Serialize)]
struct Profile<'a> {
    id: &'a str,
    bootstrap_id: &'a str,
    bootstrap_sha256: String,
    architecture: &'a str,
}

pub(super) fn append(
    initrd: &File,
    objects: &File,
    candidates: &[BootRpm],
    profile: &TrustedProfile,
    embedded_agent: &[u8],
    fresh_root: bool,
    grant: u64,
) -> Result<MaterialIdentity> {
    let mut early = initrd::inspect(initrd, fresh_root)?;
    let arch = &profile.architecture;
    ensure!(
        arch == std::env::consts::ARCH,
        "boot profile ISA is not native"
    );
    let mut scan = Scan::default();
    let mut agents = candidates.iter().filter(|rpm| rpm.name == AGENT_PACKAGE);
    let project_agent = agents.next();
    ensure!(
        agents.next().is_none(),
        "multiple eligible guest agent RPMs"
    );
    let agent_payload;
    let agent = if let Some(rpm) = project_agent {
        agent_payload = scan.rpm(objects, rpm, arch, Selection::Agent)?;
        let protocol = agent_payload.regular(AGENT_PROTOCOL, false)?;
        compatible_protocol(protocol)?;
        let agent = agent_payload.regular(AGENT_PAYLOAD, true)?;
        static_agent(agent, arch).context("validate project guest agent executable")?;
        agent
    } else {
        static_agent(embedded_agent, arch).map_err(MaterialHostError)?;
        embedded_agent
    };

    let needs_modprobe = early.needs_modprobe && early.modprobe.is_none();
    let needs_mkfs = fresh_root && early.mkfs_ext4.is_none();
    let mut source = ToolSource::new(
        objects,
        candidates,
        arch,
        &mut scan,
        Selection::Tools {
            modprobe: needs_modprobe,
            mkfs: needs_mkfs,
        },
    );
    if needs_modprobe || needs_mkfs {
        source.index()?;
    }
    let mut closure = Closure::new(source);
    if needs_modprobe {
        let (program, loader) =
            closure.program(&["usr/sbin/modprobe", "sbin/modprobe", "usr/bin/modprobe"])?;
        early.modprobe = Some(program);
        early.modprobe_loader = loader;
    }
    if needs_mkfs {
        let (program, loader) = closure.program(&["usr/sbin/mkfs.ext4", "sbin/mkfs.ext4"])?;
        early.mkfs_ext4 = Some(program);
        early.mkfs_ext4_loader = loader;
        let mut config = None;
        for path in MKFS_CONFIG {
            if let Some(node) = closure.source.resolve(path)? {
                config = Some(node);
                break;
            }
        }
        let config = config.context("project mkfs.ext4 is missing mke2fs.conf")?;
        let destination = format!("{PRIVATE_ROOT}/{}", MKFS_CONFIG[0]);
        closure.insert(destination.clone(), config.contents()?, false)?;
        early.mkfs_ext4_config = Some(format!("/{destination}"));
    }
    if early.modprobe_loader.is_some() || early.mkfs_ext4_loader.is_some() {
        early.tool_library_path = Some(format!("/{PRIVATE_LIBS}"));
    }
    let early = serde_json::to_vec(&early)?;
    let profile = serde_json::to_vec(&Profile {
        id: &profile.id,
        bootstrap_id: &profile.bootstrap_id,
        bootstrap_sha256: hex::encode(profile.bootstrap_sha256),
        architecture: arch,
    })?;
    let mut archive = Archive::default();
    archive.file("obsr/runner", agent, true)?;
    archive.file("obsr/profile", &profile, false)?;
    archive.file("obsr/early-tools", &early, false)?;

    let mut tools = Sha256::new();
    let mut stored = BTreeMap::<_, &str>::new();
    tools.update(b"obsr-early-tools-v1\0");
    hash_field(&mut tools, &early);
    for (path, (bytes, executable)) in &closure.files {
        hash_field(&mut tools, path.as_bytes());
        tools.update([u8::from(*executable)]);
        hash_field(&mut tools, bytes);
        let identity = (Rc::as_ptr(bytes), *executable);
        if let Some(&original) = stored.get(&identity) {
            archive.symlink(path, original)?;
        } else {
            archive.file(path, bytes, *executable)?;
            stored.insert(identity, path);
        }
    }
    let (overlay_sha256, overlay_bytes) =
        archive.append(initrd, grant.min(BOOT_MATERIAL_MAX_BYTES))?;
    Ok(MaterialIdentity {
        agent_sha256: Sha256::digest(agent).into(),
        overlay_sha256,
        profile_sha256: Sha256::digest(&profile).into(),
        tool_closure_sha256: tools.finalize().into(),
        protocol_minor: PROTOCOL_MINOR,
        agent_rpm_sha256: project_agent.map(|rpm| rpm.sha256),
        overlay_bytes,
    })
}

fn compatible_protocol(raw: &[u8]) -> Result<()> {
    ensure!(
        raw.len() as u64 <= SMALL_FILE_BYTES,
        "guest agent protocol file exceeds its size limit"
    );
    let range: ProtocolRange =
        serde_json::from_slice(raw).context("parse guest agent protocol range")?;
    ensure!(
        (range.min..=range.max).contains(&PROTOCOL_MINOR),
        "guest agent protocol range {}..={} does not include minor {PROTOCOL_MINOR}",
        range.min,
        range.max
    );
    Ok(())
}

fn static_agent(bytes: &[u8], arch: &str) -> Result<()> {
    ensure!(
        bytes.len() as u64 <= MEMBER_BYTES,
        "guest agent exceeds its size limit"
    );
    let elf = Elf::read(bytes, arch, true)?;
    ensure!(
        elf.interpreter.is_none() && elf.needed.is_empty(),
        "guest agent must be statically linked"
    );
    Ok(())
}

fn hash_field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

#[derive(Default)]
struct Scan {
    input: u64,
    index: u64,
    expanded: u64,
    retained: u64,
    retained_paths: usize,
}

impl Scan {
    fn rpm(
        &mut self,
        objects: &File,
        rpm: &BootRpm,
        arch: &str,
        selection: Selection,
    ) -> Result<Payload> {
        rpm.validate(arch, matches!(selection, Selection::Tools { .. }))?;
        self.input = self
            .input
            .checked_add(rpm.len)
            .context("boot RPM input size overflow")?;
        ensure!(
            self.input <= RPM_INPUT,
            "boot RPMs exceed their input limit"
        );
        rpm.verify(objects)?;

        let failed = Cell::new(false);
        let input = rpm.range(objects, &failed);
        let result = self.decode_rpm(
            BufReader::with_capacity(BLOCK, input),
            rpm.len,
            &rpm.nevra(),
            selection,
        );
        if failed.get() {
            return Err(rpm.storage("unable to read verified object range").into());
        }
        result.with_context(|| format!("read boot RPM {}", rpm.name))
    }

    fn inventory(
        &mut self,
        objects: &File,
        rpm: &BootRpm,
        arch: &str,
    ) -> Result<rpm::PackageMetadata> {
        rpm.validate(arch, true)?;
        let failed = Cell::new(false);
        let mut input = rpm.range(objects, &failed);
        let available = RPM_INDEX_BYTES - self.index;
        ensure!(available != 0, "boot RPM inventory exceeds its byte limit");
        let result = read_boot_rpm(
            &mut input,
            rpm.len,
            RPM_HEADER.min(available),
            &rpm.nevra(),
            None,
        );
        if failed.get() {
            return Err(rpm.storage("unable to read object inventory").into());
        }
        self.index += rpm.len - input.remaining;
        if result.is_err() {
            ensure!(rpm.len <= RPM_INPUT, "boot RPM exceeds its input limit");
            rpm.verify(objects)?;
        }
        result.with_context(|| format!("read boot RPM inventory {}", rpm.name))
    }

    fn decode_rpm(
        &mut self,
        mut input: impl BufRead,
        len: u64,
        nevra: &Nevra,
        selection: Selection,
    ) -> Result<Payload> {
        let metadata = read_boot_rpm(&mut input, len, RPM_HEADER, nevra, None)?;
        ensure!(
            metadata
                .header
                .get_entry_data_as_string(IndexTag::RPMTAG_PAYLOADFORMAT)?
                == "cpio",
            "RPM payload is not cpio"
        );
        let compressor = metadata.get_payload_compressor()?;
        drop(metadata);
        let payload = match compressor {
            CompressionType::None => self.cpio(&mut input, selection),
            CompressionType::Gzip => {
                self.cpio(flate2::bufread::GzDecoder::new(&mut input), selection)
            }
            CompressionType::Bzip2 => {
                self.cpio(bzip2::bufread::BzDecoder::new(&mut input), selection)
            }
            CompressionType::Xz => self.cpio(
                lzma_rust2::XzReader::new_mem_limit(&mut input, false, (RPM_WINDOW / 1024) as u32),
                selection,
            ),
            CompressionType::Zstd => self.cpio(
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    &mut input,
                    RPM_WINDOW as _,
                )?,
                selection,
            ),
        }?;
        ensure!(
            input.fill_buf()?.is_empty(),
            "unexpected data following compressed RPM payload"
        );
        Ok(payload)
    }

    fn cpio(&mut self, input: impl Read, selection: Selection) -> Result<Payload> {
        let limit = RPM_EXPANSION - self.expanded;
        let mut input = input.take(limit);
        let mut entries = Payload::default();
        let mut groups = BTreeMap::<(u32, u32, u32), LinkGroup>::new();
        let mut name = [0; 4096];
        let mut block = [0; BLOCK];
        let mut paths = BTreeSet::new();
        let mut path_bytes = 0;
        loop {
            let mut header = [0; 110];
            input.read_exact(&mut header)?;
            let crc = match &header[..6] {
                b"070701" => false,
                b"070702" => true,
                _ => bail!("unsupported RPM cpio header"),
            };
            let mut fields = [0; 13];
            for (value, field) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
                *value = parse_hex(field)?;
            }
            let [
                ino,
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
                name_size,
                expected,
            ] = fields;
            let size = u64::from(size);
            let name_size = name_size as usize;
            ensure!(
                (2..=name.len()).contains(&name_size) && (crc || expected == 0),
                "invalid RPM cpio header fields"
            );
            let raw = &mut name[..name_size];
            input.read_exact(raw)?;
            let raw = raw
                .strip_suffix(b"\0")
                .context("unterminated RPM cpio path")?;
            zero_pad(&mut input, 110 + name_size as u64)?;
            if raw == b"TRAILER!!!" {
                ensure!(
                    mode == 0 && size == 0 && expected == 0 && nlink == 1,
                    "invalid RPM cpio trailer"
                );
                break;
            }
            let path = std::str::from_utf8(raw.strip_prefix(b"./").unwrap_or(raw))?;
            ensure!(
                safe_path(path) && path != "TRAILER!!!",
                "invalid RPM cpio path {path:?}"
            );
            path_bytes += path.len();
            ensure!(
                paths.len() < MAX_MEMBERS
                    && path_bytes <= RPM_HEADER as usize
                    && paths.insert(path.to_owned()),
                "duplicate or excessive RPM cpio paths"
            );
            let retain = selection.retain(path);
            let file_type = mode & 0o170000;
            let hardlink = file_type == 0o100000 && nlink > 1;
            let key = (major, minor, ino);
            let wanted_group = hardlink && groups.contains_key(&key);
            let capture = retain || (wanted_group && size != 0);
            if retain {
                self.retained_paths += 1;
                ensure!(
                    self.retained_paths <= MAX_RETAINED_PATHS,
                    "too many boot material paths"
                );
                ensure!(
                    matches!(file_type, 0o100000 | 0o120000 | 0o040000) && nlink != 0,
                    "unsupported boot material file type: {path}"
                );
            }
            let mut bytes = if capture {
                let cap = if file_type == 0o120000 || selection.small_file(path) {
                    SMALL_FILE_BYTES
                } else {
                    MEMBER_BYTES
                };
                ensure!(size <= cap, "boot RPM member exceeds size limit: {path}");
                self.retained += size;
                ensure!(
                    self.retained <= MATERIAL_MEMORY,
                    "retained boot RPM bytes exceed limit"
                );
                vec![0; size as usize]
            } else {
                Vec::new()
            };
            let mut checksum = 0u32;
            let mut read = 0;
            while read < size {
                let n = (size - read).min(BLOCK as u64) as usize;
                let chunk = if capture {
                    &mut bytes[read as usize..read as usize + n]
                } else {
                    &mut block[..n]
                };
                input.read_exact(chunk)?;
                if crc {
                    checksum = chunk
                        .iter()
                        .fold(checksum, |sum, &byte| sum.wrapping_add(u32::from(byte)));
                }
                read += n as u64;
            }
            ensure!(checksum == expected, "RPM cpio checksum mismatch: {path}");
            zero_pad(&mut input, size)?;
            if hardlink {
                if retain || wanted_group {
                    let group = groups.entry(key).or_default();
                    if retain {
                        group.paths.push((path.to_owned(), mode & 0o111 != 0));
                    }
                    if size != 0 {
                        ensure!(
                            group.bytes.replace(Rc::new(bytes)).is_none(),
                            "duplicate RPM hard-link body: {path}"
                        );
                    }
                }
            } else if retain {
                let node = match file_type {
                    0o100000 => Node::Regular(Rc::new(bytes), mode & 0o111 != 0),
                    0o120000 => Node::Symlink(String::from_utf8(bytes)?),
                    0o040000 => {
                        ensure!(size == 0, "nonempty RPM directory: {path}");
                        continue;
                    }
                    _ => bail!("unsupported boot RPM member: {path}"),
                };
                entries.0.insert(path.to_owned(), node);
            }
        }
        for group in groups.into_values() {
            let body = group.bytes.context("missing selected RPM hard-link body")?;
            for (path, executable) in group.paths {
                ensure!(
                    !selection.small_file(&path) || body.len() as u64 <= SMALL_FILE_BYTES,
                    "boot RPM hard-linked member exceeds size limit: {path}"
                );
                entries
                    .0
                    .insert(path, Node::Regular(Rc::clone(&body), executable));
            }
        }
        let mut tail = 0;
        loop {
            let n = input.read(&mut block)?;
            if n == 0 {
                break;
            }
            tail += n;
            ensure!(
                tail <= 64 * 1024 && block[..n].iter().all(|&b| b == 0),
                "invalid data after RPM cpio trailer"
            );
        }
        ensure!(
            input.limit() != 0,
            "boot RPM expansion exceeds per-job limit"
        );
        self.expanded += limit - input.limit();
        Ok(entries)
    }
}

struct ObjectRange<'a> {
    objects: &'a File,
    offset: u64,
    remaining: u64,
    failed: &'a Cell<bool>,
}

impl Read for ObjectRange<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.remaining.min(bytes.len() as u64) as usize;
        if let Err(error) = self.objects.read_exact_at(&mut bytes[..n], self.offset) {
            self.failed.set(true);
            return Err(error);
        }
        self.offset += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn parse_hex(bytes: &[u8]) -> Result<u32> {
    bytes.iter().try_fold(0, |value, &b| {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => bail!("invalid cpio hexadecimal field"),
        };
        Ok(value * 16 + u32::from(digit))
    })
}

fn zero_pad(input: &mut impl Read, len: u64) -> Result<()> {
    let mut padding = [0; 3];
    let padding = &mut padding[..((4 - len % 4) % 4) as usize];
    input.read_exact(padding)?;
    ensure!(padding.iter().all(|&b| b == 0), "nonzero RPM cpio padding");
    Ok(())
}

#[derive(Clone, Copy)]
enum Selection {
    Agent,
    Tools { modprobe: bool, mkfs: bool },
}

impl Selection {
    fn retain(self, path: &str) -> bool {
        let Self::Tools { modprobe, mkfs } = self else {
            return matches!(path, AGENT_PAYLOAD | AGENT_PROTOCOL);
        };
        if modprobe
            && matches!(
                path,
                "usr/sbin/modprobe"
                    | "sbin/modprobe"
                    | "usr/bin/modprobe"
                    | "bin/modprobe"
                    | "usr/bin/kmod"
                    | "usr/sbin/kmod"
                    | "bin/kmod"
                    | "sbin/kmod"
            )
        {
            return true;
        }
        if mkfs
            && (MKFS_CONFIG.contains(&path)
                || path.rsplit_once('/').is_some_and(|(dir, name)| {
                    matches!(dir, "sbin" | "usr/sbin")
                        && matches!(name, "mke2fs" | "mkfs.ext2" | "mkfs.ext3" | "mkfs.ext4")
                }))
        {
            return true;
        }
        matches!(path, "bin" | "sbin")
            || LIB_DIRS.contains(&path)
            || path
                .rsplit_once('/')
                .is_some_and(|(dir, name)| LIB_DIRS.contains(&dir) && name.contains(".so"))
    }

    fn small_file(self, path: &str) -> bool {
        path == AGENT_PROTOCOL || MKFS_CONFIG.contains(&path)
    }
}

#[derive(Default)]
struct LinkGroup {
    paths: Vec<(String, bool)>,
    bytes: Option<Rc<Vec<u8>>>,
}

#[derive(Clone, PartialEq, Eq)]
enum Node {
    Regular(Rc<Vec<u8>>, bool),
    Symlink(String),
}

impl Node {
    fn bytes(&self) -> Result<&[u8]> {
        match self {
            Self::Regular(bytes, _) => Ok(bytes),
            Self::Symlink(_) => bail!("expected regular boot material"),
        }
    }

    fn executable(&self) -> bool {
        matches!(self, Self::Regular(_, true))
    }

    fn contents(self) -> Result<Rc<Vec<u8>>> {
        match self {
            Self::Regular(bytes, _) => Ok(bytes),
            Self::Symlink(_) => bail!("expected regular boot material"),
        }
    }
}

#[derive(Default)]
struct Payload(BTreeMap<String, Node>);

impl Payload {
    fn regular(&self, path: &str, executable: bool) -> Result<&[u8]> {
        let node = self
            .0
            .get(path)
            .with_context(|| format!("RPM is missing /{path}"))?;
        ensure!(
            !executable || node.executable(),
            "RPM path is not executable: /{path}"
        );
        node.bytes()
            .with_context(|| format!("RPM path is not a regular file: /{path}"))
    }
}

fn resolve_path(
    path: &str,
    mut node_at: impl FnMut(&str) -> Result<Option<Node>>,
) -> Result<Option<Node>> {
    ensure!(
        safe_path(path) && path.len() < 4096,
        "invalid boot material path: {path}"
    );
    let mut pending = path.rsplit('/').map(str::to_owned).collect::<Vec<_>>();
    let mut resolved = String::new();
    let mut hops = 0;
    while let Some(part) = pending.pop() {
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                ensure!(
                    !resolved.is_empty(),
                    "boot material link escapes package root: {path}"
                );
                resolved.truncate(resolved.rfind('/').unwrap_or(0));
                continue;
            }
            _ => (),
        }
        let parent = resolved.len();
        if parent != 0 {
            resolved.push('/');
        }
        resolved.push_str(&part);
        ensure!(
            resolved.len() < 4096,
            "boot material link exceeds path limit"
        );
        match node_at(&resolved)? {
            Some(Node::Symlink(target)) => {
                hops += 1;
                ensure!(
                    hops <= 40
                        && !target.is_empty()
                        && !target.bytes().any(|b| b.is_ascii_control()),
                    "invalid boot material symlink: {resolved}"
                );
                if target.starts_with('/') {
                    resolved.clear();
                } else {
                    resolved.truncate(parent);
                }
                pending.extend(target.rsplit('/').map(str::to_owned));
            }
            Some(node) if pending.is_empty() => return Ok(Some(node)),
            Some(_) => bail!("non-directory ancestor in boot material path: {resolved}"),
            None => (),
        }
    }
    Ok(None)
}

struct ToolSource<'a> {
    objects: &'a File,
    candidates: &'a [BootRpm],
    arch: &'a str,
    scan: &'a mut Scan,
    selection: Selection,
    index: BTreeMap<String, Vec<usize>>,
    loaded: BTreeMap<usize, Payload>,
}

impl<'a> ToolSource<'a> {
    fn new(
        objects: &'a File,
        candidates: &'a [BootRpm],
        arch: &'a str,
        scan: &'a mut Scan,
        selection: Selection,
    ) -> Self {
        Self {
            objects,
            candidates,
            arch,
            scan,
            selection,
            index: BTreeMap::new(),
            loaded: BTreeMap::new(),
        }
    }

    fn index(&mut self) -> Result<()> {
        ensure!(
            self.candidates.len() <= MAX_CANDIDATES,
            "too many boot material candidates"
        );
        let mut matches = 0;
        let mut path = String::new();
        for (id, rpm) in self.candidates.iter().enumerate() {
            if rpm.name == AGENT_PACKAGE {
                continue;
            }
            let metadata = self.scan.inventory(self.objects, rpm, self.arch)?;
            let mut index_path = |path: &str| -> Result<()> {
                if let Some(path) = path.strip_prefix('/')
                    && self.selection.retain(path)
                {
                    ensure!(
                        safe_path(path) && path.len() < 4096,
                        "invalid tool path in project RPM: {path}"
                    );
                    matches += 1;
                    ensure!(
                        matches <= MAX_INDEX_PATHS,
                        "too many candidate boot tool paths"
                    );
                    if let Some(ids) = self.index.get_mut(path) {
                        if ids.last() != Some(&id) {
                            ids.push(id);
                        }
                    } else {
                        self.index.insert(path.to_owned(), vec![id]);
                    }
                }
                Ok(())
            };
            if metadata.header.entry_is_present(IndexTag::RPMTAG_BASENAMES) {
                for (directory, name) in metadata.get_file_paths_split()? {
                    path.clear();
                    path.push_str(directory);
                    path.push_str(name);
                    index_path(&path)?;
                }
            } else if metadata
                .header
                .entry_is_present(IndexTag::RPMTAG_OLDFILENAMES)
            {
                for path in metadata
                    .header
                    .get_entry_data_as_string_array(IndexTag::RPMTAG_OLDFILENAMES)?
                    .iter()
                {
                    index_path(path)?;
                }
            }
        }
        Ok(())
    }

    fn resolve(&mut self, path: &str) -> Result<Option<Node>> {
        resolve_path(path, |path| {
            let Some(ids) = self.index.get(path) else {
                return Ok(None);
            };
            let mut found = None;
            for &id in ids {
                let payload = match self.loaded.entry(id) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let payload = self.scan.rpm(
                            self.objects,
                            &self.candidates[id],
                            self.arch,
                            self.selection,
                        )?;
                        entry.insert(payload)
                    }
                };
                if let Some(node) = payload.0.get(path) {
                    if let Some(existing) = &found {
                        ensure!(existing == node, "conflicting project RPM members: {path}");
                    } else {
                        found = Some(node.clone());
                    }
                }
            }
            Ok(found)
        })
    }

    fn library(&mut self, path: &str) -> Result<Option<Node>> {
        if let Some(node) = self.resolve(path)? {
            return Ok(Some(node));
        }
        // A merged /usr may be created outside the selected library RPMs.
        if path.starts_with("lib64/") || path.starts_with("lib/") {
            return self.resolve(&format!("usr/{path}"));
        }
        Ok(None)
    }
}

struct Closure<'a> {
    source: ToolSource<'a>,
    files: BTreeMap<String, (Rc<Vec<u8>>, bool)>,
    libraries: BTreeSet<String>,
}

impl<'a> Closure<'a> {
    fn new(source: ToolSource<'a>) -> Self {
        Self {
            source,
            files: BTreeMap::new(),
            libraries: BTreeSet::new(),
        }
    }

    fn insert(&mut self, path: String, bytes: Rc<Vec<u8>>, executable: bool) -> Result<()> {
        if let Some(existing) = self.files.get(&path) {
            ensure!(
                existing.0 == bytes && existing.1 == executable,
                "conflicting boot tool closure: {path}"
            );
        } else {
            self.files.insert(path, (bytes, executable));
        }
        Ok(())
    }

    fn program(&mut self, paths: &[&str]) -> Result<(String, Option<String>)> {
        let mut program = None;
        for &path in paths {
            if let Some(node) = self.source.resolve(path)? {
                program = Some((path, node));
                break;
            }
        }
        let (path, node) =
            program.with_context(|| format!("project boot tool not found: {}", paths[0]))?;
        ensure!(node.executable(), "boot tool is not executable: {path}");
        let bytes = node.contents()?;
        let elf = Elf::read(&bytes, self.source.arch, true)
            .with_context(|| format!("inspect boot tool /{path}"))?;
        ensure!(
            elf.interpreter.is_some() || elf.needed.is_empty(),
            "tool /{path} needs libraries but has no ELF interpreter"
        );
        let destination = format!("{PRIVATE_ROOT}/{path}");
        self.insert(destination.clone(), Rc::clone(&bytes), true)?;
        let loader = if let Some(loader) = elf.interpreter {
            let path = loader
                .strip_prefix('/')
                .context("tool interpreter path is not absolute")?;
            let leaf = path
                .rsplit_once('/')
                .context("invalid tool interpreter path")?
                .1;
            let expected = match self.source.arch {
                "x86_64" => "ld-linux-x86-64.so.2",
                "aarch64" => "ld-linux-aarch64.so.1",
                _ => bail!("unsupported boot material architecture"),
            };
            ensure!(
                leaf == expected,
                "unsupported boot tool interpreter: {loader}"
            );
            let node = self
                .source
                .library(path)?
                .with_context(|| format!("project RPMs do not provide ELF interpreter {loader}"))?;
            ensure!(
                node.executable(),
                "project ELF interpreter is not executable: {loader}"
            );
            let bytes = node.contents()?;
            let interpreter = Elf::read(&bytes, self.source.arch, true)
                .with_context(|| format!("inspect ELF interpreter {loader}"))?;
            ensure!(
                interpreter.interpreter.is_none(),
                "project ELF interpreter itself needs an interpreter: {loader}"
            );
            let destination = format!("{PRIVATE_ROOT}/{path}");
            self.insert(destination.clone(), Rc::clone(&bytes), true)?;
            self.dependencies(interpreter.needed.into_iter().map(str::to_owned).collect())?;
            Some(format!("/{destination}"))
        } else {
            None
        };
        self.dependencies(elf.needed.into_iter().map(str::to_owned).collect())?;
        Ok((format!("/{destination}"), loader))
    }

    fn dependencies(&mut self, mut pending: Vec<String>) -> Result<()> {
        while let Some(name) = pending.pop() {
            if self.libraries.contains(&name) {
                continue;
            }
            ensure!(
                self.libraries.len() < MAX_NEEDED,
                "boot tool library closure is too large"
            );
            let mut node = None;
            // Select a native library from its conventional, non-hwcaps directories.
            for dir in LIB_DIRS {
                if let Some(found) = self.source.library(&format!("{dir}/{name}"))? {
                    node = Some(found);
                    break;
                }
            }
            let node = node.with_context(|| {
                format!("project RPMs do not provide early tool library {name}")
            })?;
            let executable = node.executable();
            let bytes = node.contents()?;
            let elf = Elf::read(&bytes, self.source.arch, false)
                .with_context(|| format!("inspect early tool library {name}"))?;
            pending.extend(elf.needed.into_iter().map(str::to_owned));
            self.insert(format!("{PRIVATE_LIBS}/{name}"), bytes, executable)?;
            self.libraries.insert(name);
        }
        Ok(())
    }
}

struct Elf<'a> {
    interpreter: Option<&'a str>,
    needed: Vec<&'a str>,
}

impl<'a> Elf<'a> {
    fn read(bytes: &'a [u8], arch: &str, executable: bool) -> Result<Self> {
        let header = span(bytes, 0, 64)?;
        let word = |i| u16::from_le_bytes([header[i], header[i + 1]]);
        let machine = match arch {
            "x86_64" => 62,
            "aarch64" => 183,
            _ => bail!("unsupported boot material architecture"),
        };
        let kind = word(16);
        let count = word(56);
        ensure!(
            &header[..7] == b"\x7fELF\x02\x01\x01"
                && (kind == 3 || (executable && kind == 2))
                && word(18) == machine
                && u32_at(header, 20)? == 1
                && word(52) == 64
                && word(54) == 56
                && (1..=1024).contains(&count),
            "expected native ELF64 program"
        );
        let entry = u64_at(header, 24)?;
        let phdr = span(bytes, u64_at(header, 32)?, u64::from(count) * 56)?;
        let mut interpreter = None;
        let mut dynamic = None;
        let mut load = false;
        let mut entry_executable = false;
        for p in phdr.as_chunks::<56>().0 {
            let offset = u64_at(p, 8)?;
            let size = u64_at(p, 32)?;
            match u32_at(p, 0)? {
                1 => {
                    span(bytes, offset, size)?;
                    let address = u64_at(p, 16)?;
                    let memsize = u64_at(p, 40)?;
                    ensure!(size <= memsize, "invalid ELF load segment");
                    load = true;
                    entry_executable |= u32_at(p, 4)? & 1 != 0
                        && entry.checked_sub(address).is_some_and(|delta| delta < size);
                }
                2 => ensure!(
                    dynamic.replace(span(bytes, offset, size)?).is_none(),
                    "multiple ELF dynamic sections"
                ),
                3 => {
                    ensure!(
                        (2..=4096).contains(&size),
                        "invalid ELF interpreter path length"
                    );
                    let path = span(bytes, offset, size)?
                        .strip_suffix(b"\0")
                        .context("unterminated ELF interpreter path")?;
                    let path = std::str::from_utf8(path)?;
                    ensure!(
                        path.strip_prefix('/').is_some_and(safe_path)
                            && interpreter.replace(path).is_none(),
                        "invalid or duplicate ELF interpreter path"
                    );
                }
                _ => (),
            }
        }
        ensure!(
            load && (!executable || entry_executable),
            "ELF has no suitable load segment"
        );
        let needed = if let Some(dynamic) = dynamic {
            Self::needed(bytes, phdr, dynamic)?
        } else {
            Vec::new()
        };
        Ok(Self {
            interpreter,
            needed,
        })
    }

    fn needed(bytes: &'a [u8], phdr: &[u8], dynamic: &[u8]) -> Result<Vec<&'a str>> {
        ensure!(
            dynamic.len().is_multiple_of(16),
            "invalid ELF dynamic section length"
        );
        let mut table = None;
        let mut size = None;
        let mut offsets = Vec::new();
        let mut terminated = false;
        for info in dynamic.as_chunks::<16>().0 {
            let value = u64_at(info, 8)?;
            match u64_at(info, 0)? {
                0 => {
                    terminated = true;
                    break;
                }
                1 => {
                    ensure!(offsets.len() < MAX_NEEDED, "too many ELF dependencies");
                    offsets.push(value);
                }
                5 => ensure!(table.replace(value).is_none(), "duplicate ELF string table"),
                10 => ensure!(
                    size.replace(value).is_none(),
                    "duplicate ELF string table size"
                ),
                15 | 29 | 0x6fff_fefb | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff => {
                    bail!("unsupported ELF loader search path or implicit library dependency")
                }
                _ => (),
            }
        }
        ensure!(terminated, "unterminated ELF dynamic section");
        if offsets.is_empty() {
            return Ok(Vec::new());
        }
        let address = table.context("ELF dependencies have no string table")?;
        let size = size.context("ELF dependencies have no string table size")?;
        let mut table = None;
        for p in phdr.as_chunks::<56>().0 {
            if u32_at(p, 0)? != 1 {
                continue;
            }
            let Some(delta) = address.checked_sub(u64_at(p, 16)?) else {
                continue;
            };
            let segment_size = u64_at(p, 32)?;
            if delta
                .checked_add(size)
                .is_some_and(|end| end <= segment_size)
            {
                let offset = u64_at(p, 8)?
                    .checked_add(delta)
                    .context("ELF string table offset overflow")?;
                table = Some(span(bytes, offset, size)?);
                break;
            }
        }
        let table = table.context("ELF string table is outside loadable content")?;
        offsets
            .into_iter()
            .map(|offset| {
                let tail = table
                    .get(usize::try_from(offset)?..)
                    .context("ELF dependency name offset is out of range")?;
                let end = tail
                    .iter()
                    .take(256)
                    .position(|&b| b == 0)
                    .context("unterminated ELF dependency name")?;
                let name = std::str::from_utf8(&tail[..end])?;
                ensure!(
                    !name.is_empty()
                        && !matches!(name, "." | "..")
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric()
                                || matches!(b, b'.' | b'-' | b'_' | b'+')),
                    "invalid ELF dependency name"
                );
                Ok(name)
            })
            .collect()
    }
}

fn span(bytes: &[u8], offset: u64, len: u64) -> Result<&[u8]> {
    let start = usize::try_from(offset)?;
    let end = start
        .checked_add(usize::try_from(len)?)
        .context("ELF range overflow")?;
    bytes.get(start..end).context("ELF range out of bounds")
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        span(bytes, offset as u64, 4)?.try_into()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        span(bytes, offset as u64, 8)?.try_into()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpio_member(
        archive: &mut Vec<u8>,
        name: &str,
        mode: u32,
        links: u32,
        bytes: &[u8],
    ) -> Result<()> {
        use std::io::Write as _;
        write!(
            archive,
            "07070100000001{mode:08x}0000000000000000{links:08x}00000000{:08x}00000000000000000000000000000000{:08x}00000000",
            bytes.len(),
            name.len() + 1,
        )?;
        archive.extend_from_slice(name.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(bytes);
        archive.resize(archive.len().next_multiple_of(4), 0);
        Ok(())
    }

    #[test]
    fn selected_hard_link_can_use_an_unselected_body_without_retaining_its_name() -> Result<()> {
        let mut archive = Vec::new();
        cpio_member(&mut archive, AGENT_PAYLOAD, 0o100755, 2, &[])?;
        cpio_member(&mut archive, "usr/bin/unselected", 0o100755, 2, b"body")?;
        cpio_member(&mut archive, "TRAILER!!!", 0, 1, &[])?;
        let payload = Scan::default().cpio(&*archive, Selection::Agent)?;
        assert_eq!(payload.regular(AGENT_PAYLOAD, true)?, b"body");
        assert!(!payload.0.contains_key("usr/bin/unselected"));
        Ok(())
    }

    #[test]
    fn static_agent_rejects_needed_libraries_without_an_interpreter() -> Result<()> {
        fn word(bytes: &mut [u8], offset: usize, value: u16) {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn long(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut elf = [0u8; 256];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        word(&mut elf, 16, 3);
        word(&mut elf, 18, 62);
        elf[20] = 1;
        long(&mut elf, 24, 240);
        long(&mut elf, 32, 64);
        word(&mut elf, 52, 64);
        word(&mut elf, 54, 56);
        word(&mut elf, 56, 2);
        elf[64] = 1;
        elf[68] = 1;
        long(&mut elf, 96, 256);
        long(&mut elf, 104, 256);
        elf[120] = 2;
        long(&mut elf, 128, 176);
        long(&mut elf, 152, 64);
        static_agent(&elf, "x86_64")?;

        long(&mut elf, 176, 1);
        long(&mut elf, 192, 5);
        long(&mut elf, 200, 240);
        long(&mut elf, 208, 10);
        long(&mut elf, 216, 10);
        elf[240..250].copy_from_slice(b"libc.so.6\0");
        assert!(
            static_agent(&elf, "x86_64")
                .is_err_and(|e| e.to_string().contains("statically linked"))
        );
        Ok(())
    }

    #[test]
    fn protocol_requires_the_current_minor_and_exact_schema() -> Result<()> {
        compatible_protocol(
            format!(r#"{{"min":{PROTOCOL_MINOR},"max":{PROTOCOL_MINOR}}}"#).as_bytes(),
        )?;
        assert!(
            compatible_protocol(
                format!(
                    r#"{{"min":{},"max":{}}}"#,
                    PROTOCOL_MINOR + 1,
                    PROTOCOL_MINOR + 2
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(compatible_protocol(br#"{"min":0,"max":0,"major":1}"#).is_err());
        Ok(())
    }

    #[test]
    fn resolves_package_links_without_escaping_private_root() -> Result<()> {
        let payload = Payload(BTreeMap::from([
            (
                "usr/bin/kmod".into(),
                Node::Regular(Rc::new(b"program".to_vec()), true),
            ),
            (
                "usr/sbin/modprobe".into(),
                Node::Symlink("../bin/kmod".into()),
            ),
            (
                "sbin/modprobe".into(),
                Node::Symlink("../../outside".into()),
            ),
        ]));
        let resolve = |path| resolve_path(path, |path| Ok(payload.0.get(path).cloned()));
        assert_eq!(
            resolve("usr/sbin/modprobe")?
                .context("missing tool")?
                .bytes()?,
            b"program"
        );
        assert!(resolve("sbin/modprobe").is_err());
        Ok(())
    }

    #[test]
    fn digest_mismatch_is_storage_failure_even_when_rpm_is_unparseable() -> Result<()> {
        use std::io::Write as _;
        let mut file = tempfile::tempfile()?;
        file.write_all(b"not an rpm")?;
        let arch = std::env::consts::ARCH;
        let rpm = BootRpm {
            name: AGENT_PACKAGE.into(),
            version: None,
            release: None,
            epoch: None,
            arch: Some(arch.into()),
            offset: 0,
            len: 10,
            sha256: [0; 32],
        };
        assert!(
            Scan::default()
                .rpm(&file, &rpm, arch, Selection::Agent)
                .is_err_and(|err| err.is::<MaterialStorageError>())
        );
        Ok(())
    }

    fn static_fixture(tag: u8) -> [u8; 128] {
        let mut elf = [0_u8; 128];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 2;
        elf[18] = if cfg!(target_arch = "x86_64") {
            62
        } else {
            183
        };
        elf[20] = 1;
        elf[24] = 120;
        elf[32] = 64;
        elf[52] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        elf[68] = 5;
        elf[96] = 128;
        elf[104] = 128;
        elf[120] = tag;
        elf
    }

    fn rpm_fixture(
        disk: &mut File,
        name: &str,
        arch: &str,
        files: &[(&str, &[u8], u16)],
    ) -> Result<BootRpm> {
        use std::io::Write as _;

        let mut builder = rpm::PackageBuilder::new(name, "1", "MIT", arch, "boot fixture");
        builder
            .using_config(rpm::BuildConfig::v4().compression(CompressionType::None))
            .release("1");
        for (path, bytes, mode) in files {
            builder.with_file_contents(*bytes, rpm::FileOptions::new(*path).permissions(*mode))?;
        }
        let mut bytes = Vec::new();
        builder.build()?.write(&mut bytes)?;
        let offset = disk.metadata()?.len();
        disk.write_all(&bytes)?;
        Ok(BootRpm {
            name: name.into(),
            arch: Some(arch.into()),
            version: Some("1".into()),
            release: Some("1".into()),
            epoch: None,
            offset,
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        })
    }

    #[test]
    fn fills_only_missing_tools_and_prefers_the_frozen_project_agent() -> Result<()> {
        use std::io::Write as _;

        let mut disk = tempfile::tempfile()?;
        let arch = std::env::consts::ARCH;
        let elf = static_fixture(1);
        let project = static_fixture(2);
        let bounds = format!(r#"{{"min":{PROTOCOL_MINOR},"max":{PROTOCOL_MINOR}}}"#);
        let candidates = [
            rpm_fixture(
                &mut disk,
                "tools-testing",
                arch,
                &[
                    ("/usr/sbin/modprobe", &elf, 0o755),
                    ("/usr/sbin/mkfs.ext4", &elf, 0o755),
                ],
            )?,
            rpm_fixture(
                &mut disk,
                "mkfs-config-testing",
                "noarch",
                &[("/etc/mke2fs.conf", b"[defaults]\n", 0o644)],
            )?,
            rpm_fixture(
                &mut disk,
                AGENT_PACKAGE,
                arch,
                &[
                    ("/usr/lib/obsr/obsr-guest-agent", &project, 0o755),
                    (
                        "/usr/lib/obsr/obsr-guest-agent.protocol.json",
                        bounds.as_bytes(),
                        0o644,
                    ),
                ],
            )?,
        ];
        for have_modprobe in [true, false] {
            let mut raw = Vec::new();
            if have_modprobe {
                cpio_member(&mut raw, "usr", 0o040755, 1, &[])?;
                cpio_member(&mut raw, "usr/sbin", 0o040755, 1, &[])?;
                cpio_member(&mut raw, "usr/sbin/modprobe", 0o100755, 1, &elf)?;
            }
            cpio_member(&mut raw, "TRAILER!!!", 0, 1, &[])?;
            let mut initrd = tempfile::tempfile()?;
            initrd.write_all(&raw)?;
            let material = append(
                &initrd,
                &disk,
                &candidates,
                &super::super::trusted_profile(),
                &elf,
                true,
                64 * 1024,
            )?;
            assert_eq!(material.agent_rpm_sha256, Some(candidates[2].sha256));
            assert_eq!(
                material.agent_sha256,
                <[u8; 32]>::from(Sha256::digest(project))
            );
            let mut overlay = vec![0; material.overlay_bytes as usize];
            initrd.read_exact_at(&mut overlay, raw.len() as u64)?;
            let contains = |path: &[u8]| overlay.windows(path.len()).any(|entry| entry == path);
            assert!(contains(b"obsr/tools/root/usr/sbin/mkfs.ext4\0"));
            assert!(contains(b"obsr/tools/root/etc/mke2fs.conf\0"));
            assert_eq!(
                contains(b"obsr/tools/root/usr/sbin/modprobe\0"),
                !have_modprobe
            );
        }
        Ok(())
    }
}
