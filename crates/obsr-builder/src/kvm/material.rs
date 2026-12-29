// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::FileExt as _,
};

use anyhow::{Context as _, Result, bail, ensure};
use obsr_proto::builder::{
    PROTOCOL_MINOR,
    v1::{Nevra, RecipeFormat},
};
use rpm::{CompressionType, IndexTag};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    extract::packages,
    initrd::validate_initrd,
    overlay::{Archive, safe_path},
};
use crate::{core::TrustedProfile, runtime::read_boot_rpm};

/// Largest allowed append, including alignment before the newc archive.
pub const BOOT_MATERIAL_MAX_BYTES: u64 = 32 * 1024 * 1024;
const PACKAGE_INPUT: u64 = 128 * 1024 * 1024;
const PACKAGE_EXPANSION: u64 = 256 * 1024 * 1024;
const RPM_HEADER: u64 = 8 * 1024 * 1024;
const RPM_WINDOW: u64 = 32 * 1024 * 1024;
const MAX_RPM_MEMBERS: usize = 65_536;
const MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const PROTOCOL_BYTES: u64 = 4096;
const BLOCK: usize = 32 * 1024;
const AGENT_PACKAGE: &str = "obsr-guest-agent";
const AGENT_PAYLOAD: &[u8] = b"usr/lib/obsr/obsr-guest-agent";
const AGENT_PROTOCOL: &[u8] = b"usr/lib/obsr/obsr-guest-agent.protocol.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentObject {
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) release: Option<String>,
    pub(super) epoch: Option<String>,
    pub(super) arch: Option<String>,
    pub(super) offset: u64,
    pub(super) len: u64,
    pub(super) sha256: [u8; 32],
}

impl AgentObject {
    fn read(&self, objects: &File, format: RecipeFormat) -> Result<Vec<u8>> {
        ensure!(
            self.name == AGENT_PACKAGE,
            "wrong project guest agent package name"
        );
        let arch = super::extract::package_arch(format);
        ensure!(
            self.arch.as_deref() == Some(arch),
            "project guest agent package does not match native ISA"
        );
        ensure!(
            (1..=PACKAGE_INPUT).contains(&self.len),
            "invalid project guest agent object size"
        );
        self.offset
            .checked_add(self.len)
            .context("guest agent object range overflow")?;
        let nevra = Nevra {
            name: self.name.clone(),
            version: self.version.clone(),
            release: self.release.clone(),
            epoch: self.epoch.clone(),
            arch: self.arch.clone(),
        };
        let failed = Cell::new(false);
        let mut hash = Sha256::new();
        let mut input = BufReader::with_capacity(
            BLOCK,
            ObjectRange {
                objects,
                offset: self.offset,
                remaining: self.len,
                failed: &failed,
                hash: &mut hash,
            },
        );
        let mut payload = AgentPayload::default();
        let result = if format == RecipeFormat::Rpm {
            read_rpm(&mut input, self.len, &nevra, &mut payload)
        } else {
            packages::visit(
                format,
                &mut input,
                self.len,
                PACKAGE_EXPANSION,
                &nevra,
                |path, len, mode, body| {
                    if let Some(member) = AgentMember::from_path(path) {
                        let slot = payload.claim(member, mode)?;
                        ensure!(
                            len <= member.max_bytes(),
                            "oversized guest agent member {member}"
                        );
                        slot.resize(len as usize, 0);
                        body.read_exact(slot)?;
                    }
                    Ok(())
                },
            )
        };
        if failed.get() || io::copy(&mut input, &mut io::sink()).is_err() {
            return Err(self.storage("unable to read verified object range").into());
        }
        drop(input);
        if <[u8; 32]>::from(hash.finalize()) != self.sha256 {
            return Err(self.storage("SHA-256 mismatch").into());
        }
        result.context("read project guest agent package")?;
        compatible_protocol(
            &payload
                .protocol
                .context("guest agent protocol member missing")?,
        )?;
        let executable = payload
            .executable
            .context("guest agent executable member missing")?;
        static_agent(&executable).context("validate project guest agent executable")?;
        Ok(executable)
    }

    fn storage(&self, cause: &'static str) -> MaterialStorageError {
        MaterialStorageError {
            object: hex::encode(self.sha256),
            cause,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MaterialIdentity {
    pub(super) agent_sha256: [u8; 32],
    pub(super) overlay_sha256: [u8; 32],
    pub(super) profile_sha256: [u8; 32],
    pub(super) protocol_minor: u32,
    pub(super) agent_object_sha256: Option<[u8; 32]>,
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

#[derive(Serialize)]
struct EarlyTools {
    modprobe: &'static str,
    mkfs_ext4: Option<&'static str>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "restricted boot material input contract"
)]
pub(super) fn append(
    initrd: &File,
    objects: &File,
    candidate: Option<&AgentObject>,
    format: RecipeFormat,
    profile: &TrustedProfile,
    embedded_agent: &[u8],
    fresh_root: bool,
    grant: u64,
) -> Result<MaterialIdentity> {
    validate_initrd(initrd)?;
    let arch = &profile.architecture;
    ensure!(
        arch == std::env::consts::ARCH,
        "boot profile ISA is not native"
    );
    let project_agent = candidate
        .map(|object| object.read(objects, format))
        .transpose()?;
    let agent = if let Some(project_agent) = &project_agent {
        project_agent.as_slice()
    } else {
        static_agent(embedded_agent).map_err(MaterialHostError)?;
        embedded_agent
    };
    // The boot package supplies these paths and their dependencies. PID 1
    // invokes modprobe only for drivers that did not register as built-ins.
    let early = serde_json::to_vec(&EarlyTools {
        modprobe: "/sbin/modprobe",
        mkfs_ext4: fresh_root.then_some("/sbin/mkfs.ext4"),
    })?;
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
    let (overlay_sha256, overlay_bytes) =
        archive.append(initrd, grant.min(BOOT_MATERIAL_MAX_BYTES))?;
    Ok(MaterialIdentity {
        agent_sha256: Sha256::digest(agent).into(),
        overlay_sha256,
        profile_sha256: Sha256::digest(&profile).into(),
        protocol_minor: PROTOCOL_MINOR,
        agent_object_sha256: candidate.map(|object| object.sha256),
        overlay_bytes,
    })
}

fn compatible_protocol(raw: &[u8]) -> Result<()> {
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

#[derive(Clone, Copy)]
enum AgentMember {
    Executable,
    Protocol,
}

impl std::fmt::Display for AgentMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Executable => "executable",
            Self::Protocol => "protocol",
        })
    }
}

impl AgentMember {
    fn from_path(path: &[u8]) -> Option<Self> {
        match path {
            AGENT_PAYLOAD => Some(Self::Executable),
            AGENT_PROTOCOL => Some(Self::Protocol),
            _ => None,
        }
    }

    fn max_bytes(self) -> u64 {
        match self {
            Self::Executable => MEMBER_BYTES,
            Self::Protocol => PROTOCOL_BYTES,
        }
    }
}

#[derive(Default)]
struct AgentPayload {
    executable: Option<Vec<u8>>,
    protocol: Option<Vec<u8>>,
}

impl AgentPayload {
    fn slot(&mut self, member: AgentMember) -> &mut Option<Vec<u8>> {
        match member {
            AgentMember::Executable => &mut self.executable,
            AgentMember::Protocol => &mut self.protocol,
        }
    }

    fn claim(&mut self, member: AgentMember, mode: u32) -> Result<&mut Vec<u8>> {
        ensure!(
            mode & 0o170000 == 0o100000,
            "guest agent {member} must be a regular file"
        );
        ensure!(
            !matches!(member, AgentMember::Executable) || mode & 0o111 != 0,
            "guest agent file is not executable"
        );
        let slot = self.slot(member);
        ensure!(slot.is_none(), "duplicate guest agent {member} member");
        Ok(slot.insert(Vec::new()))
    }
}

struct ObjectRange<'a> {
    objects: &'a File,
    offset: u64,
    remaining: u64,
    failed: &'a Cell<bool>,
    hash: &'a mut Sha256,
}

impl Read for ObjectRange<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.remaining.min(bytes.len() as u64) as usize;
        if let Err(error) = self.objects.read_exact_at(&mut bytes[..n], self.offset) {
            self.failed.set(true);
            return Err(error);
        }
        self.hash.update(&bytes[..n]);
        self.offset += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_rpm(
    mut input: impl BufRead,
    len: u64,
    nevra: &Nevra,
    output: &mut AgentPayload,
) -> Result<()> {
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
    match compressor {
        CompressionType::None => read_cpio(&mut input, output),
        CompressionType::Gzip => read_cpio(flate2::bufread::GzDecoder::new(&mut input), output),
        CompressionType::Bzip2 => read_cpio(bzip2::bufread::BzDecoder::new(&mut input), output),
        CompressionType::Xz => read_cpio(
            lzma_rust2::XzReader::new_mem_limit(&mut input, false, (RPM_WINDOW / 1024) as u32),
            output,
        ),
        CompressionType::Zstd => {
            let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                &mut input,
                RPM_WINDOW as _,
            )?;
            let size = read_cpio(&mut decoder, output)?;
            let declared = decoder.decoder.content_size();
            ensure!(
                declared == 0 || declared == size,
                "RPM zstd payload size mismatch"
            );
            if let Some(expected) = decoder.decoder.get_checksum_from_data() {
                ensure!(
                    decoder.decoder.get_calculated_checksum() == Some(expected),
                    "RPM zstd payload checksum mismatch"
                );
            }
            Ok(size)
        }
    }?;
    ensure!(
        input.fill_buf()?.is_empty(),
        "unexpected data following RPM payload"
    );
    Ok(())
}

fn read_cpio(input: impl Read, output: &mut AgentPayload) -> Result<u64> {
    let mut input = input.take(PACKAGE_EXPANSION);
    let mut name = [0; 4096];
    let mut block = [0; BLOCK];
    let mut paths = BTreeSet::new();
    let mut path_bytes = 0;
    // The RPM newc writer stores hard-link data on its final member. Only
    // remember groups whose previously seen member is the agent or protocol.
    let mut links = BTreeMap::<(u32, u32, u32), AgentMember>::new();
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
            paths.len() < MAX_RPM_MEMBERS
                && path_bytes <= RPM_HEADER as usize
                && paths.insert(path.to_owned()),
            "duplicate or excessive RPM cpio paths"
        );
        let key = (major, minor, ino);
        let hardlink = mode & 0o170000 == 0o100000 && nlink > 1;
        let member = AgentMember::from_path(path.as_bytes());
        let selected = if let Some(member) = member {
            ensure!(nlink != 0, "guest agent member has zero links");
            let slot = output.claim(member, mode)?;
            if hardlink {
                ensure!(
                    links.insert(key, member).is_none(),
                    "guest agent and protocol share an RPM hard link"
                );
            }
            Some((member, slot))
        } else if hardlink
            && size != 0
            && let Some(&member) = links.get(&key)
        {
            let slot = output.slot(member).get_or_insert_with(Vec::new);
            ensure!(slot.is_empty(), "duplicate RPM hard-link body: {path}");
            Some((member, slot))
        } else {
            None
        };
        let mut retained = if let Some((member, slot)) = selected {
            ensure!(size <= member.max_bytes(), "oversized guest agent {member}");
            slot.resize(size as usize, 0);
            Some(slot.as_mut_slice())
        } else {
            None
        };
        let mut checksum = 0u32;
        let mut read = 0;
        while read < size {
            let n = (size - read).min(BLOCK as u64) as usize;
            let chunk = match &mut retained {
                Some(bytes) => &mut bytes[read as usize..read as usize + n],
                None => &mut block[..n],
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
    }
    for member in links.into_values() {
        ensure!(
            output
                .slot(member)
                .as_ref()
                .is_some_and(|body| !body.is_empty()),
            "missing selected RPM hard-link body"
        );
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
    ensure!(input.limit() != 0, "boot RPM expansion exceeds limit");
    Ok(PACKAGE_EXPANSION - input.limit())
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

fn static_agent(bytes: &[u8]) -> Result<()> {
    let machine = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        _ => bail!("unsupported guest agent architecture"),
    };
    ensure!(
        bytes.len() as u64 <= MEMBER_BYTES,
        "guest agent exceeds its size limit"
    );
    let header = span(bytes, 0, 64)?;
    let word = |i| u16::from_le_bytes([header[i], header[i + 1]]);
    let count = word(56);
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(word(16), 2 | 3)
            && word(18) == machine
            && u32_at(header, 20)? == 1
            && word(52) == 64
            && word(54) == 56
            && (1..=1024).contains(&count),
        "expected x86-64 ELF program"
    );
    let entry = u64_at(header, 24)?;
    let phdr = span(bytes, u64_at(header, 32)?, u64::from(count) * 56)?;
    let mut entry_executable = false;
    let mut dynamic = None;
    for program in phdr.as_chunks::<56>().0 {
        let offset = u64_at(program, 8)?;
        let size = u64_at(program, 32)?;
        match u32_at(program, 0)? {
            1 => {
                span(bytes, offset, size)?;
                let addr = u64_at(program, 16)?;
                ensure!(size <= u64_at(program, 40)?, "invalid ELF load segment");
                entry_executable |= u32_at(program, 4)? & 1 != 0
                    && entry.checked_sub(addr).is_some_and(|delta| delta < size);
            }
            2 => ensure!(
                dynamic.replace(span(bytes, offset, size)?).is_none(),
                "multiple ELF dynamic sections"
            ),
            3 => bail!("guest agent must be statically linked"),
            _ => (),
        }
    }
    ensure!(entry_executable, "ELF has no executable entry point");
    if let Some(dynamic) = dynamic {
        ensure!(
            dynamic.len().is_multiple_of(16),
            "invalid ELF dynamic section length"
        );
        // Static PIE may still have a dynamic section for self-relocation.
        for info in dynamic.as_chunks::<16>().0 {
            match u64_at(info, 0)? {
                0 => return Ok(()),
                1 | 15 | 29 | 0x6fff_fefb | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff => {
                    bail!("guest agent must be statically linked");
                }
                _ => (),
            }
        }
        bail!("unterminated ELF dynamic section");
    }
    Ok(())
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
    use std::io::Write as _;

    fn cpio_member(
        archive: &mut Vec<u8>,
        name: &[u8],
        mode: u32,
        links: u32,
        bytes: &[u8],
    ) -> Result<()> {
        write!(
            archive,
            "07070100000001{mode:08x}0000000000000000{links:08x}00000000{:08x}00000000000000000000000000000000{:08x}00000000",
            bytes.len(),
            name.len() + 1,
        )?;
        archive.extend_from_slice(name);
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(bytes);
        archive.resize(archive.len().next_multiple_of(4), 0);
        Ok(())
    }

    #[test]
    fn selected_hard_link_can_use_an_unselected_body() -> Result<()> {
        let mut archive = Vec::new();
        cpio_member(&mut archive, AGENT_PAYLOAD, 0o100755, 2, &[])?;
        cpio_member(&mut archive, b"usr/bin/unselected", 0o100755, 2, b"body")?;
        cpio_member(&mut archive, b"TRAILER!!!", 0, 1, &[])?;
        let mut payload = AgentPayload::default();
        read_cpio(&*archive, &mut payload)?;
        assert_eq!(payload.executable.as_deref(), Some(b"body".as_slice()));
        Ok(())
    }

    #[test]
    fn static_agent_rejects_needed_libraries_without_an_interpreter() -> Result<()> {
        let mut elf = [0u8; 256];
        elf[..128].copy_from_slice(&static_fixture(0));
        elf[16] = 3;
        elf[24] = 240;
        elf[56] = 2;
        elf[97] = 1;
        elf[96] = 0;
        elf[105] = 1;
        elf[104] = 0;
        elf[120] = 2;
        elf[128] = 176;
        elf[152] = 64;
        static_agent(&elf)?;
        elf[176] = 1;
        assert!(static_agent(&elf).is_err_and(|e| e.to_string().contains("statically linked")));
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
    fn digest_mismatch_is_storage_failure_even_when_rpm_is_unparseable() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"not an rpm")?;
        let rpm = AgentObject {
            name: AGENT_PACKAGE.into(),
            version: None,
            release: None,
            epoch: None,
            arch: Some(std::env::consts::ARCH.into()),
            offset: 0,
            len: 10,
            sha256: [0; 32],
        };
        assert!(
            rpm.read(&file, RecipeFormat::Rpm)
                .is_err_and(|err| err.is::<MaterialStorageError>())
        );
        Ok(())
    }

    fn static_fixture(tag: u8) -> [u8; 128] {
        let mut elf = [0_u8; 128];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 2;
        elf[18] = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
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

    fn rpm_fixture(disk: &mut File, files: &[(&str, &[u8], u16)]) -> Result<AgentObject> {
        let mut builder = rpm::PackageBuilder::new(
            AGENT_PACKAGE,
            "1",
            "MIT",
            std::env::consts::ARCH,
            "boot fixture",
        );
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
        Ok(AgentObject {
            name: AGENT_PACKAGE.into(),
            arch: Some(std::env::consts::ARCH.into()),
            version: Some("1".into()),
            release: Some("1".into()),
            epoch: None,
            offset,
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        })
    }

    #[test]
    fn prefers_frozen_project_agent_and_does_not_fall_back_to_embedded() -> Result<()> {
        let mut disk = tempfile::tempfile()?;
        let embedded = static_fixture(1);
        let project = static_fixture(2);
        let bounds = format!(r#"{{"min":{PROTOCOL_MINOR},"max":{PROTOCOL_MINOR}}}"#);
        let agent = "/usr/lib/obsr/obsr-guest-agent";
        let protocol = "/usr/lib/obsr/obsr-guest-agent.protocol.json";
        let invalid = rpm_fixture(
            &mut disk,
            &[
                (agent, &project, 0o644),
                (protocol, bounds.as_bytes(), 0o644),
            ],
        )?;
        let valid = rpm_fixture(
            &mut disk,
            &[
                (agent, &project, 0o755),
                (protocol, bounds.as_bytes(), 0o644),
            ],
        )?;
        let mut raw = Vec::new();
        cpio_member(&mut raw, b"TRAILER!!!", 0, 1, &[])?;
        let mut initrd = tempfile::tempfile()?;
        initrd.write_all(&raw)?;
        let profile = super::super::trusted_profile();
        let compose = |candidate| {
            append(
                &initrd,
                &disk,
                Some(candidate),
                RecipeFormat::Rpm,
                &profile,
                &embedded,
                true,
                64 * 1024,
            )
        };
        assert!(compose(&invalid).is_err_and(|err| format!("{err:#}").contains("not executable")));
        assert_eq!(initrd.metadata()?.len(), raw.len() as u64);
        let material = compose(&valid)?;
        assert_eq!(material.agent_object_sha256, Some(valid.sha256));
        assert_eq!(
            material.agent_sha256,
            <[u8; 32]>::from(Sha256::digest(project))
        );
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn debian_agent_requires_matching_control_identity() -> Result<()> {
        fn tar(files: &[(&str, &[u8], u32)]) -> Result<Vec<u8>> {
            let mut tar = tar::Builder::new(Vec::new());
            for &(name, bytes, mode) in files {
                let mut header = tar::Header::new_ustar();
                header.set_size(bytes.len() as u64);
                header.set_mode(mode);
                tar.append_data(&mut header, name, bytes)?;
            }
            Ok(tar.into_inner()?)
        }

        let agent = static_fixture(3);
        let bounds = format!(r#"{{"min":{PROTOCOL_MINOR},"max":{PROTOCOL_MINOR}}}"#);
        for (name, valid) in [(AGENT_PACKAGE, true), ("different-agent", false)] {
            let control = format!("Package: {name}\nVersion: 1-1\nArchitecture: amd64\n\n");
            let control = tar(&[("control", control.as_bytes(), 0o644)])?;
            let data = tar(&[
                ("usr/lib/obsr/obsr-guest-agent", &agent, 0o755),
                (
                    "usr/lib/obsr/obsr-guest-agent.protocol.json",
                    bounds.as_bytes(),
                    0o644,
                ),
            ])?;
            let mut bytes = b"!<arch>\n".to_vec();
            for (name, member) in [
                ("debian-binary", b"2.0\n".as_slice()),
                ("control.tar", &control),
                ("data.tar", &data),
            ] {
                writeln!(
                    bytes,
                    "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
                    0,
                    0,
                    0,
                    100644,
                    member.len()
                )?;
                bytes.extend_from_slice(member);
                if !member.len().is_multiple_of(2) {
                    bytes.push(b'\n');
                }
            }
            let mut objects = tempfile::tempfile()?;
            objects.write_all(&bytes)?;
            let object = AgentObject {
                name: AGENT_PACKAGE.into(),
                version: Some("1".into()),
                release: Some("1".into()),
                epoch: None,
                arch: Some("amd64".into()),
                offset: 0,
                len: bytes.len() as u64,
                sha256: Sha256::digest(&bytes).into(),
            };
            let result = object.read(&objects, RecipeFormat::Debian);
            if valid {
                assert_eq!(result?, agent);
            } else {
                assert!(result.is_err_and(|err| {
                    format!("{err:#}").contains("native package identity does not match")
                }));
            }
        }
        Ok(())
    }
}
