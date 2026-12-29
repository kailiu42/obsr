//! Independent RFC-0009 verifier for the four worker/osc release packages,
//! SHA256SUMS, and the output of `gh attestation verify --format json`.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt,
    fs::{self, File},
    io::{BufRead as _, BufReader, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use flate2::bufread::GzDecoder;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tar::{Archive, EntryType};

use super::hex_digest;

const ARCHES: [&str; 2] = ["x86_64", "aarch64"];
const PACKAGES: [&str; 2] = ["obsr-osc", "obsr-worker"];
const WORKER_PAYLOAD: [&str; 4] = [
    "bin/obsr-worker",
    "systemd/obsr-worker.service",
    "systemd/obsr-worker@.service",
    "worker.example.yaml",
];
const OSC_PAYLOAD: [&str; 1] = ["bin/osc"];
const LICENSES: [&str; 4] = [
    "licenses/GPL-2.0.txt",
    "licenses/GPL-3.0.txt",
    "licenses/THIRD-PARTY-LICENSES.html",
    "licenses/libsolv-LICENSE.BSD",
];
const CHECKSUMS_FILE: &str = "SHA256SUMS";
const MANIFEST_FILE: &str = "MANIFEST.json";
const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
const BUILD_TYPE: &str = "https://actions.github.io/buildtypes/workflow/v1";
const WORKFLOW_PATH: &str = ".github/workflows/release.yml";

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const SECTION_HEADER_SIZE: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedAgent {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageRecord {
    pub name: String,
    pub arch: String,
    pub archive_sha256: String,
    pub embedded_agent: EmbeddedAgent,
    #[serde(deserialize_with = "unique_map")]
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSummary {
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub repo: String,
    pub checksums_sha256: String,
    #[serde(deserialize_with = "unique_map")]
    pub packages: BTreeMap<String, PackageRecord>,
}

impl ReleaseSummary {
    pub(super) fn validate(
        &self,
        version: &str,
        tag: &str,
        commit: &str,
        repo: &str,
    ) -> Result<()> {
        validate_identity(version, tag, commit, repo)?;
        ensure!(
            self.version == version
                && self.tag == tag
                && self.commit == commit
                && self.repo == repo,
            "release.json identity does not match the requested release"
        );
        ensure!(
            is_lower_hex(&self.checksums_sha256, 64),
            "release.json has an invalid SHA256SUMS digest"
        );
        ensure!(
            self.packages.len() == ARCHES.len() * PACKAGES.len(),
            "release.json must contain exactly four dual-architecture packages"
        );
        for (filename, (name, arch)) in release_archives(version) {
            let record = self
                .packages
                .get(&filename)
                .with_context(|| format!("release.json missing package {filename}"))?;
            ensure!(
                record.name == name && record.arch == arch,
                "release.json {filename} package name or architecture mismatch"
            );
            ensure!(
                is_lower_hex(&record.archive_sha256, 64)
                    && record.files.values().all(|digest| is_lower_hex(digest, 64))
                    && record.files.contains_key(payload(name)[0])
                    && is_lower_hex(&record.embedded_agent.sha256, 64)
                    && record.embedded_agent.length >= ELF_HEADER_SIZE as u64
                    && record
                        .embedded_agent
                        .offset
                        .checked_add(record.embedded_agent.length)
                        .is_some_and(|end| end <= MAX_ARCHIVE_BYTES),
                "release.json {filename} has invalid file digests or embedded agent metadata"
            );
        }
        for arch in ARCHES {
            let worker =
                &self.packages[&format!("obsr-worker-{version}-{arch}.tar.gz")].embedded_agent;
            let osc = &self.packages[&format!("obsr-osc-{version}-{arch}.tar.gz")].embedded_agent;
            ensure!(
                worker.sha256 == osc.sha256 && worker.length == osc.length,
                "worker and osc embedded agents differ for {arch}"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageManifest {
    name: String,
    version: String,
    arch: String,
    repo: String,
    tag: String,
    commit: String,
    glibc: String,
    embedded_agent: EmbeddedAgent,
    #[serde(deserialize_with = "unique_map")]
    files: BTreeMap<String, String>,
}

fn unique_map<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Unique<T> {
        type Value = BTreeMap<String, T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with unique keys")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, T>()? {
                match result.entry(key) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(value);
                    }
                    std::collections::btree_map::Entry::Occupied(slot) => {
                        return Err(de::Error::custom(format!(
                            "duplicate JSON key {:?}",
                            slot.key()
                        )));
                    }
                }
            }
            Ok(result)
        }
    }

    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn numeric_version(version: &str, components: usize, canonical: bool) -> bool {
    let mut parts = version.split('.');
    parts.clone().count() == components
        && parts.all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (!canonical || part.len() == 1 || !part.starts_with('0'))
        })
}

fn validate_identity(version: &str, tag: &str, commit: &str, repo: &str) -> Result<()> {
    ensure!(
        numeric_version(version, 3, true),
        "expected semver version X.Y.Z, got {version:?}"
    );
    ensure!(
        tag == format!("v{version}"),
        "expected tag v{version}, got {tag:?}"
    );
    ensure!(
        is_lower_hex(commit, 40),
        "expected 40-char lowercase git commit SHA, got {commit:?}"
    );
    ensure!(
        repo.split_once('/').is_some_and(|(owner, name)| {
            !owner.is_empty()
                && !matches!(name, "" | "." | "..")
                && owner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        }),
        "expected repository owner/name, got {repo:?}"
    );
    Ok(())
}

fn open_regular(path: &Path) -> Result<(File, u64)> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.file_type().is_file(),
        "expected regular file: {}",
        path.display()
    );
    Ok((
        File::open(path).with_context(|| format!("open {}", path.display()))?,
        meta.len(),
    ))
}

fn sha256_file(path: &Path) -> Result<String> {
    let (file, _) = open_regular(path)?;
    Ok(hash_reader(file)?.1)
}

struct HashingReader<R> {
    inner: R,
    digest: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.digest.update(&buffer[..count]);
        Ok(count)
    }
}

fn hash_reader(mut reader: impl Read) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut size = 0;
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok((size, hex_digest(&hasher.finalize())));
        }
        size += count as u64;
        hasher.update(&buffer[..count]);
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let (file, len) = open_regular(path)?;
    ensure!(
        len <= limit,
        "file {} exceeds {limit} bytes",
        path.display()
    );
    let mut data = Vec::with_capacity(len as usize);
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit,
        "file {} exceeds {limit} bytes",
        path.display()
    );
    Ok(data)
}

fn payload(name: &str) -> &'static [&'static str] {
    if name == "obsr-worker" {
        &WORKER_PAYLOAD
    } else {
        &OSC_PAYLOAD
    }
}

fn release_archives(
    version: &str,
) -> impl Iterator<Item = (String, (&'static str, &'static str))> + '_ {
    ARCHES.into_iter().flat_map(move |arch| {
        PACKAGES
            .into_iter()
            .map(move |name| (format!("{name}-{version}-{arch}.tar.gz"), (name, arch)))
    })
}

fn parse_checksums<'a>(
    raw: &'a [u8],
    expected: &BTreeMap<String, (&str, &str)>,
) -> Result<BTreeMap<&'a str, &'a str>> {
    let text = std::str::from_utf8(raw).context("SHA256SUMS must be valid UTF-8")?;
    ensure!(
        text.ends_with('\n'),
        "SHA256SUMS must be newline-terminated"
    );
    let mut entries = BTreeMap::new();
    for line in text.split_terminator('\n') {
        let digest = line
            .get(..64)
            .filter(|s| is_lower_hex(s, 64))
            .with_context(|| format!("invalid SHA-256 digest in SHA256SUMS line: {line:?}"))?;
        let name = line[64..]
            .strip_prefix("  ")
            .or_else(|| line[64..].strip_prefix(" *"))
            .with_context(|| format!("malformed SHA256SUMS line: {line:?}"))?;
        ensure!(
            expected.contains_key(name),
            "unexpected package in SHA256SUMS: {name:?}"
        );
        ensure!(
            entries.insert(name, digest).is_none(),
            "duplicate entry in SHA256SUMS: {name:?}"
        );
    }
    ensure!(
        entries.len() == expected.len(),
        "SHA256SUMS must list all {} archives, got {}",
        expected.len(),
        entries.len()
    );
    Ok(entries)
}

// Callers validate the size of the complete ELF record before reading fields.
fn elf_field<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    *data[offset..]
        .first_chunk()
        .expect("field fits in a validated ELF record")
}

fn elf_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(elf_field(data, offset))
}

fn elf_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(elf_field(data, offset))
}

fn elf_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(elf_field(data, offset))
}

fn elf_slice(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = usize::try_from(offset.checked_add(size)?).ok()?;
    data.get(usize::try_from(offset).ok()?..end)
}

fn static_dynamic_table(data: &[u8], label: &str) -> Result<()> {
    ensure!(
        !data.is_empty() && data.len().is_multiple_of(16),
        "{label}: malformed dynamic table"
    );
    for record in data.as_chunks::<16>().0 {
        match elf_u64(record, 0) {
            0 => return Ok(()), // DT_NULL
            1 => bail!("{label} is not static (DT_NEEDED)"),
            _ => {}
        }
    }
    bail!("{label}: unterminated dynamic table")
}

// The manifest describes a literal ELF inside the host's read-only load data.
// All guest-relative offsets below are bounded by that slice, not by the host.
fn inspect_elf(
    data: &[u8],
    arch: &str,
    label: &str,
    embedded: Option<&EmbeddedAgent>,
) -> Result<()> {
    ensure!(
        data.len() >= ELF_HEADER_SIZE
            && data.starts_with(b"\x7fELF\x02\x01\x01")
            && matches!(elf_u16(data, 16), 2 | 3)
            && elf_u32(data, 20) == 1
            && usize::from(elf_u16(data, 52)) == ELF_HEADER_SIZE,
        "{label}: expected a loadable little-endian ELF64"
    );
    let machine = elf_u16(data, 18);
    ensure!(
        matches!((arch, machine), ("x86_64", 62) | ("aarch64", 183)),
        "{label}: ELF architecture mismatch (e_machine={machine}, expected {arch})"
    );
    let entry = elf_u64(data, 24);
    let phoff = elf_u64(data, 32);
    let phnum = elf_u16(data, 56);
    ensure!(
        phoff >= ELF_HEADER_SIZE as u64
            && usize::from(elf_u16(data, 54)) == PROGRAM_HEADER_SIZE
            && !matches!(phnum, 0 | 0xffff),
        "{label}: invalid program header table"
    );
    let program = elf_slice(data, phoff, u64::from(phnum) * PROGRAM_HEADER_SIZE as u64)
        .with_context(|| format!("{label}: out-of-bounds program header table"))?;
    let mut executable_entry = false;
    let mut agent_is_mapped = false;
    for ph in program.as_chunks::<PROGRAM_HEADER_SIZE>().0 {
        let kind = elf_u32(ph, 0);
        if kind == 0 {
            continue;
        } // PT_NULL
        let flags = elf_u32(ph, 4);
        let offset = elf_u64(ph, 8);
        let addr = elf_u64(ph, 16);
        let size = elf_u64(ph, 32);
        let mem_size = elf_u64(ph, 40);
        let align = elf_u64(ph, 48);
        let segment = if size == 0 {
            &[]
        } else {
            elf_slice(data, offset, size)
                .with_context(|| format!("{label}: segment is out of bounds"))?
        };
        match kind {
            1 => {
                // PT_LOAD
                ensure!(
                    size <= mem_size
                        && addr.checked_add(mem_size).is_some()
                        && (align <= 1
                            || (align.is_power_of_two() && addr % align == offset % align)),
                    "{label}: invalid PT_LOAD"
                );
                executable_entry |= flags & 1 != 0 && entry >= addr && entry - addr < size;
                // PF_R set, PF_W clear; the whole agent must fit in one segment.
                agent_is_mapped |= flags & 6 == 4
                    && embedded.is_some_and(|agent| {
                        agent.offset >= offset
                            && agent.offset - offset <= size
                            && agent.length <= size - (agent.offset - offset)
                    });
            }
            2 if embedded.is_none() => static_dynamic_table(segment, label)?, // PT_DYNAMIC
            3 if embedded.is_none() => bail!("{label} is not static (PT_INTERP)"),
            _ => {}
        }
    }
    ensure!(
        executable_entry,
        "{label}: entry point is not in executable file data"
    );
    if let Some(agent) = embedded {
        ensure!(
            agent.length >= ELF_HEADER_SIZE as u64,
            "{label}: truncated embedded agent"
        );
        let guest = elf_slice(data, agent.offset, agent.length)
            .with_context(|| format!("{label}: embedded agent is out of bounds"))?;
        ensure!(
            agent_is_mapped,
            "{label}: embedded agent is outside a readable non-writable PT_LOAD"
        );
        ensure!(
            hex_digest(&Sha256::digest(guest)) == agent.sha256,
            "{label}: embedded agent digest mismatch"
        );
        inspect_elf(guest, arch, "embedded agent", None)?;
    }

    let shoff = elf_u64(data, 40);
    let shnum = elf_u16(data, 60);
    let shstrndx = elf_u16(data, 62);
    if shoff == 0 {
        ensure!(
            shnum == 0 && shstrndx == 0,
            "{label}: missing section header table"
        );
    } else {
        ensure!(
            shoff >= ELF_HEADER_SIZE as u64
                && usize::from(elf_u16(data, 58)) == SECTION_HEADER_SIZE
                && (1..0xff00).contains(&shnum)
                && shstrndx < shnum,
            "{label}: invalid section header table"
        );
        let sections = elf_slice(data, shoff, u64::from(shnum) * SECTION_HEADER_SIZE as u64)
            .with_context(|| format!("{label}: out-of-bounds section header table"))?;
        for sh in sections.as_chunks::<SECTION_HEADER_SIZE>().0 {
            let kind = elf_u32(sh, 4);
            if matches!(kind, 0 | 8) {
                continue;
            } // SHT_NULL or SHT_NOBITS
            let size = elf_u64(sh, 32);
            let contents = if size == 0 {
                &[]
            } else {
                elf_slice(data, elf_u64(sh, 24), size)
                    .with_context(|| format!("{label}: section is out of bounds"))?
            };
            if kind == 6 && embedded.is_none() {
                // SHT_DYNAMIC
                static_dynamic_table(contents, label)?;
            }
        }
    }
    Ok(())
}

struct ReleaseIdentity<'a> {
    version: &'a str,
    tag: &'a str,
    commit: &'a str,
    repo: &'a str,
}

fn check_archive(
    path: &Path,
    name: &str,
    arch: &str,
    id: &ReleaseIdentity<'_>,
    expected_sha256: &str,
) -> Result<(PackageRecord, String)> {
    let (file, _) = open_regular(path)?;
    let input = HashingReader {
        inner: file,
        digest: Sha256::new(),
    };
    let mut archive = Archive::new(GzDecoder::new(BufReader::new(input)));
    let root = format!("{name}-{}-{arch}", id.version);
    let prefix = format!("{root}/");
    let binary = payload(name)[0];
    let expected_files: BTreeSet<_> = payload(name)
        .iter()
        .copied()
        .chain(LICENSES)
        .chain([MANIFEST_FILE])
        .collect();
    let expected_dirs: BTreeSet<_> = expected_files
        .iter()
        .filter_map(|rel| rel.rsplit_once('/').map(|(parent, _)| parent))
        .chain([""])
        .collect();
    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut manifest = None;
    let mut elf = None;
    let mut total_bytes = 0;
    for entry in archive.entries()?.raw(true) {
        let mut entry = entry.context("read tar member")?;
        let header = entry.header();
        ensure!(header.as_ustar().is_some(), "expected a USTAR archive");
        let kind = header.entry_type();
        ensure!(
            matches!(kind, EntryType::Directory | EntryType::Regular),
            "unsupported tar entry type {kind:?}"
        );
        ensure!(
            header.uid()? == 0 && header.gid()? == 0,
            "tar member must be owned by root:root"
        );
        let path_bytes = entry.path_bytes().into_owned();
        let member = std::str::from_utf8(&path_bytes).context("non-UTF-8 tar path")?;
        let member = if kind == EntryType::Directory {
            member.strip_suffix('/').unwrap_or(member)
        } else {
            member
        };
        ensure!(
            !member.contains('\\')
                && !member.bytes().any(|b| b < 32 || b == 127)
                && member
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")),
            "unsafe archive path: {member:?}"
        );
        let rel = if member == root {
            ""
        } else {
            member
                .strip_prefix(&prefix)
                .with_context(|| format!("tar member {member:?} is outside {root}"))?
        };
        if !rel.is_empty() {
            let parent = rel.rsplit_once('/').map_or("", |(parent, _)| parent);
            ensure!(
                dirs.contains(parent),
                "tar member {member:?} is missing its parent directory"
            );
        }
        if kind == EntryType::Directory {
            let rel = *expected_dirs
                .get(rel)
                .with_context(|| format!("unexpected directory {member:?}"))?;
            ensure!(dirs.insert(rel), "duplicate tar member: {member:?}");
            ensure!(
                entry.size() == 0 && header.mode()? == 0o755,
                "invalid tar directory metadata: {member:?}"
            );
            continue;
        }
        let rel = *expected_files
            .get(rel)
            .with_context(|| format!("unexpected payload file {member:?}"))?;
        let mode = if rel == binary { 0o755 } else { 0o644 };
        ensure!(header.mode()? == mode, "invalid tar file mode: {member:?}");
        let size = entry.size();
        ensure!(
            size <= MAX_ARCHIVE_BYTES - total_bytes,
            "archive exceeds uncompressed size limit"
        );
        total_bytes += size;
        if rel == MANIFEST_FILE {
            ensure!(manifest.is_none(), "duplicate tar member: {member:?}");
            ensure!(
                size <= MAX_METADATA_BYTES,
                "MANIFEST.json exceeds size limit"
            );
            let mut bytes = Vec::with_capacity(size as usize);
            ensure!(
                entry.read_to_end(&mut bytes)? as u64 == size,
                "truncated tar member: {member:?}"
            );
            manifest = Some(
                serde_json::from_slice::<PackageManifest>(&bytes).context("parse MANIFEST.json")?,
            );
        } else {
            ensure!(!files.contains_key(rel), "duplicate tar member: {member:?}");
            let digest = if rel == binary {
                let mut bytes = Vec::with_capacity(size as usize);
                ensure!(
                    entry.read_to_end(&mut bytes)? as u64 == size,
                    "truncated tar member: {member:?}"
                );
                let digest = hex_digest(&Sha256::digest(&bytes));
                elf = Some(bytes);
                digest
            } else {
                let (read, digest) = hash_reader(entry)?;
                ensure!(read == size, "truncated tar member: {member:?}");
                digest
            };
            files.insert(rel.to_owned(), digest);
        }
    }
    // tar stops at the first zero block. Consume the second and the optional
    // USTAR record padding, checking gzip CRC and rejecting appended payload.
    let mut decoder = archive.into_inner();
    let mut tail = Vec::new();
    (&mut decoder).take(10_240).read_to_end(&mut tail)?;
    let mut input = decoder.into_inner();
    ensure!(
        (512..10_240).contains(&tail.len())
            && tail.len().is_multiple_of(512)
            && tail.iter().all(|b| *b == 0)
            && input.fill_buf()?.is_empty(),
        "unexpected data after the tar terminator"
    );
    let archive_sha256 = hex_digest(&input.into_inner().digest.finalize());
    ensure!(
        archive_sha256 == expected_sha256,
        "SHA256SUMS digest mismatch for {root}.tar.gz"
    );
    let manifest = manifest.context("archive missing MANIFEST.json")?;
    ensure!(
        dirs == expected_dirs && files.len() + 1 == expected_files.len(),
        "archive has incomplete payload inventory"
    );
    ensure!(
        manifest.name == name
            && manifest.arch == arch
            && manifest.version == id.version
            && manifest.repo == id.repo
            && manifest.tag == id.tag
            && manifest.commit == id.commit,
        "MANIFEST.json identity mismatch in {root}"
    );
    ensure!(
        manifest.files == files,
        "MANIFEST.json file inventory or digests do not match archive contents"
    );
    ensure!(
        numeric_version(&manifest.glibc, 2, false) || numeric_version(&manifest.glibc, 3, false),
        "invalid builder glibc version in MANIFEST.json"
    );
    inspect_elf(
        &elf.context("missing host binary")?,
        arch,
        binary,
        Some(&manifest.embedded_agent),
    )?;
    Ok((
        PackageRecord {
            name: name.to_owned(),
            arch: arch.to_owned(),
            archive_sha256,
            embedded_agent: manifest.embedded_agent,
            files,
        },
        manifest.glibc,
    ))
}

pub fn check_set(
    dir: &Path,
    version: &str,
    tag: &str,
    commit: &str,
    repo: &str,
) -> Result<ReleaseSummary> {
    validate_identity(version, tag, commit, repo)?;
    let expected: BTreeMap<_, _> = release_archives(version).collect();
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF-8 filename in release directory"))?;
        ensure!(
            entry.file_type()?.is_file(),
            "release directory entry {name:?} must be a regular file"
        );
        ensure!(
            name == CHECKSUMS_FILE || expected.contains_key(&name),
            "release directory contains unexpected asset {name:?}"
        );
        actual.insert(name);
    }
    let missing: Vec<_> = std::iter::once(CHECKSUMS_FILE)
        .chain(expected.keys().map(String::as_str))
        .filter(|name| !actual.contains(*name))
        .collect();
    ensure!(
        missing.is_empty(),
        "release directory missing required assets: {missing:?}"
    );

    let raw = read_bounded(&dir.join(CHECKSUMS_FILE), MAX_CHECKSUMS_BYTES)?;
    let checksums = parse_checksums(&raw, &expected)?;
    let id = ReleaseIdentity {
        version,
        tag,
        commit,
        repo,
    };
    let mut packages = BTreeMap::new();
    let mut glibc_versions = BTreeMap::new();
    for (filename, (name, arch)) in expected {
        let path = dir.join(&filename);
        let (package, glibc) = check_archive(&path, name, arch, &id, checksums[filename.as_str()])
            .with_context(|| format!("verify archive {filename}"))?;
        if let Some(other) = glibc_versions.insert(arch, glibc) {
            ensure!(
                glibc_versions[arch] == other,
                "worker and osc builder glibc versions differ for {arch}"
            );
        }
        packages.insert(filename, package);
    }
    let summary = ReleaseSummary {
        version: version.to_owned(),
        tag: tag.to_owned(),
        commit: commit.to_owned(),
        repo: repo.to_owned(),
        checksums_sha256: hex_digest(&Sha256::digest(raw)),
        packages,
    };
    summary.validate(version, tag, commit, repo)?;
    Ok(summary)
}

pub fn check_provenance(
    dir: &Path,
    attestation_dir: &Path,
    version: &str,
    tag: &str,
    commit: &str,
    repo: &str,
    summary: &ReleaseSummary,
) -> Result<()> {
    summary.validate(version, tag, commit, repo)?;
    let mut expected_subjects: BTreeMap<&str, &str> = summary
        .packages
        .iter()
        .map(|(name, package)| (name.as_str(), package.archive_sha256.as_str()))
        .collect();
    expected_subjects.insert(CHECKSUMS_FILE, &summary.checksums_sha256);
    let repo_url = format!("https://github.com/{repo}");
    let expected_ref = format!("refs/tags/{tag}");
    let expected_signer = format!("{repo_url}/{WORKFLOW_PATH}@{expected_ref}");
    let expected_uri = format!("git+{repo_url}@{expected_ref}");

    for (subject_name, subject_sha) in &expected_subjects {
        ensure!(
            sha256_file(&dir.join(subject_name))? == *subject_sha,
            "local file {subject_name} changed after check_set"
        );
        let att_path = attestation_dir.join(format!("{subject_name}.json"));
        let raw = read_bounded(&att_path, MAX_METADATA_BYTES)
            .with_context(|| format!("read provenance JSON for {subject_name}"))?;
        let parsed: Value = serde_json::from_slice(&raw)
            .with_context(|| format!("parse provenance JSON for {subject_name}"))?;
        let results = parsed
            .as_array()
            .filter(|arr| arr.len() == 1)
            .with_context(|| {
                format!("{subject_name}: expected single verified attestation result")
            })?;
        let verified = &results[0]["verificationResult"];
        let statement = &verified["statement"];
        let cert = verified
            .pointer("/signature/certificate")
            .and_then(Value::as_object)
            .with_context(|| format!("{subject_name}: missing signature.certificate"))?;
        ensure!(
            statement["predicateType"].as_str() == Some(PREDICATE_TYPE),
            "{subject_name}: predicateType must be {PREDICATE_TYPE}"
        );

        let subjects = statement["subject"]
            .as_array()
            .with_context(|| format!("{subject_name}: missing statement.subject"))?;
        let mut seen = BTreeSet::new();
        for item in subjects {
            let name = item["name"]
                .as_str()
                .with_context(|| format!("{subject_name}: malformed subject name"))?;
            ensure!(
                seen.insert(name),
                "{subject_name}: duplicate subject {name:?}"
            );
            let digest = item["digest"]
                .as_object()
                .filter(|digest| digest.len() == 1)
                .and_then(|digest| digest.get("sha256"))
                .and_then(Value::as_str);
            ensure!(
                digest.is_some() && expected_subjects.get(name).copied() == digest,
                "{subject_name}: statement subject {name:?} does not match the local release asset"
            );
        }
        ensure!(
            seen.len() == expected_subjects.len(),
            "{subject_name}: statement subject inventory does not match the local release assets"
        );

        let predicate = &statement["predicate"];
        let build = &predicate["buildDefinition"];
        ensure!(
            build["buildType"].as_str() == Some(BUILD_TYPE),
            "{subject_name}: buildType must be {BUILD_TYPE}"
        );
        let workflow = &build["externalParameters"]["workflow"];
        ensure!(
            workflow["ref"].as_str() == Some(expected_ref.as_str())
                && workflow["repository"].as_str() == Some(repo_url.as_str())
                && workflow["path"].as_str() == Some(WORKFLOW_PATH),
            "{subject_name}: workflow provenance mismatch"
        );
        let deps = build["resolvedDependencies"]
            .as_array()
            .filter(|deps| deps.len() == 1)
            .with_context(|| format!("{subject_name}: expected one resolved dependency"))?;
        ensure!(
            deps[0]["uri"].as_str() == Some(expected_uri.as_str())
                && deps[0].pointer("/digest/gitCommit").and_then(Value::as_str) == Some(commit),
            "{subject_name}: resolvedDependencies must pin {expected_uri} at {commit}"
        );
        ensure!(
            build
                .pointer("/internalParameters/github/runner_environment")
                .and_then(Value::as_str)
                == Some("github-hosted"),
            "{subject_name}: runner_environment must be github-hosted"
        );
        ensure!(
            predicate
                .pointer("/runDetails/builder/id")
                .and_then(Value::as_str)
                == Some(expected_signer.as_str()),
            "{subject_name}: builder.id must be {expected_signer}"
        );
        for (key, expected) in [
            ("subjectAlternativeName", expected_signer.as_str()),
            ("buildSignerURI", expected_signer.as_str()),
            ("buildSignerDigest", commit),
            ("sourceRepositoryURI", repo_url.as_str()),
            ("sourceRepositoryDigest", commit),
            ("sourceRepositoryRef", expected_ref.as_str()),
            ("runnerEnvironment", "github-hosted"),
        ] {
            ensure!(
                cert.get(key).and_then(Value::as_str) == Some(expected),
                "{subject_name}: certificate.{key} mismatch"
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires downloaded release set and gh attestation verify JSON outputs"]
fn live_release_set() -> Result<()> {
    let dir = PathBuf::from(
        env::var_os("OBSR_QA_KVM_RELEASE_DIR")
            .filter(|v| !v.is_empty())
            .context("set OBSR_QA_KVM_RELEASE_DIR to the release assets directory")?,
    );
    let version = env::var("OBSR_QA_KVM_RELEASE_VERSION")
        .context("set OBSR_QA_KVM_RELEASE_VERSION (e.g. 0.1.0)")?;
    let tag =
        env::var("OBSR_QA_KVM_RELEASE_TAG").context("set OBSR_QA_KVM_RELEASE_TAG (e.g. v0.1.0)")?;
    let commit = env::var("OBSR_QA_KVM_RELEASE_COMMIT")
        .context("set OBSR_QA_KVM_RELEASE_COMMIT to the 40-char git commit SHA")?;
    let attestations = PathBuf::from(
        env::var_os("OBSR_QA_KVM_RELEASE_ATTESTATIONS")
            .filter(|v| !v.is_empty())
            .context("set OBSR_QA_KVM_RELEASE_ATTESTATIONS to the directory of gh JSON outputs")?,
    );
    let repo = env::var("OBSR_QA_KVM_RELEASE_REPO").unwrap_or_else(|_| "kailiu42/obsr".to_owned());

    let summary = check_set(&dir, &version, &tag, &commit, &repo)?;
    check_provenance(
        &dir,
        &attestations,
        &version,
        &tag,
        &commit,
        &repo,
        &summary,
    )?;
    let out_path = env::var_os("OBSR_QA_KVM_RELEASE_OUT")
        .filter(|v| !v.is_empty())
        .map_or_else(|| attestations.join("release.json"), PathBuf::from);
    let json = serde_json::to_string_pretty(&summary)?;
    fs::write(&out_path, format!("{json}\n"))
        .with_context(|| format!("write release summary to {}", out_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use tar::{Builder, Header};

    const VERSION: &str = "0.1.0";
    const TAG: &str = "v0.1.0";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const REPO: &str = "kailiu42/obsr";
    const ALTERED_PACKAGE: &str = "obsr-osc-0.1.0-aarch64.tar.gz";
    const AGENT_OFFSET: usize = 192;

    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Commit,
        HostIsa,
        AgentIsa,
        AgentDigest,
        OutOfRangeAgent,
        WritableAgent,
        DynamicAgent,
        TruncatedAgentSegment,
        MixedAgent,
        DuplicateTarMember,
        RunnerPayload,
        Symlink,
        Traversal,
    }

    fn put16(data: &mut [u8], offset: usize, n: u16) {
        data[offset..][..2].copy_from_slice(&n.to_le_bytes());
    }

    fn put32(data: &mut [u8], offset: usize, n: u32) {
        data[offset..][..4].copy_from_slice(&n.to_le_bytes());
    }

    fn put64(data: &mut [u8], offset: usize, n: u64) {
        data[offset..][..8].copy_from_slice(&n.to_le_bytes());
    }

    fn fixture_elf(arch: &str, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut bytes, 16, 3);
        put16(&mut bytes, 18, if arch == "x86_64" { 62 } else { 183 });
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 24, 176);
        put64(&mut bytes, 32, 64);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 1);
        put32(&mut bytes, 64, 1);
        put32(&mut bytes, 68, 5);
        put64(&mut bytes, 96, len as u64);
        put64(&mut bytes, 104, len as u64);
        bytes
    }

    fn append(
        tar: &mut Builder<GzEncoder<File>>,
        member: &str,
        data: &[u8],
        mode: u32,
        kind: EntryType,
    ) -> Result<()> {
        let mut header = Header::new_ustar();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1234);
        header.set_size(data.len() as u64);
        tar.append_data(&mut header, member, data)?;
        Ok(())
    }

    fn build_package(
        dir: &Path,
        filename: &str,
        name: &str,
        arch: &str,
        fault: Fault,
    ) -> Result<()> {
        let mut guest = fixture_elf(
            if matches!(fault, Fault::AgentIsa) {
                "x86_64"
            } else {
                arch
            },
            192,
        );
        if matches!(fault, Fault::DynamicAgent) {
            put16(&mut guest, 56, 2);
            put32(&mut guest, 120, 2); // PT_DYNAMIC
            put64(&mut guest, 128, 176);
            put64(&mut guest, 152, 16);
            put64(&mut guest, 176, 1); // DT_NEEDED
        }
        if matches!(fault, Fault::MixedAgent) {
            guest[176] = 33;
        }
        if matches!(fault, Fault::TruncatedAgentSegment) {
            // This exceeds the agent slice despite fitting in the enclosing load.
            let oversized = guest.len() as u64 + 1;
            put64(&mut guest, 96, oversized);
            put64(&mut guest, 104, oversized);
        }
        let mut host = fixture_elf(
            if matches!(fault, Fault::HostIsa) {
                "x86_64"
            } else {
                arch
            },
            AGENT_OFFSET + guest.len() + 64,
        );
        if matches!(fault, Fault::WritableAgent) {
            put32(&mut host, 68, 7);
        }
        host[AGENT_OFFSET..][..guest.len()].copy_from_slice(&guest);
        let binary = payload(name)[0];
        let mut files: BTreeMap<_, _> = payload(name)
            .iter()
            .copied()
            .chain(LICENSES)
            .map(|member| (member, member.as_bytes()))
            .collect();
        files.insert(binary, &host);
        if matches!(fault, Fault::RunnerPayload) {
            files.insert("native-runner.cpio", b"runner");
        }
        let inventory: BTreeMap<_, _> = files
            .iter()
            .map(|(&member, data)| (member, hex_digest(&Sha256::digest(data))))
            .collect();
        let manifest = json!({
            "name": name, "version": VERSION, "arch": arch, "repo": REPO, "tag": TAG,
            "commit": if matches!(fault, Fault::Commit) { "f".repeat(40) } else { COMMIT.to_owned() },
            "glibc": "2.38",
            "embedded_agent": {
                "offset": if matches!(fault, Fault::OutOfRangeAgent) { host.len() } else { AGENT_OFFSET },
                "length": guest.len(),
                "sha256": if matches!(fault, Fault::AgentDigest) { "0".repeat(64) } else { hex_digest(&Sha256::digest(&guest)) },
            },
            "files": inventory,
        });
        let manifest = serde_json::to_vec(&manifest)?;
        files.insert(MANIFEST_FILE, &manifest);

        let root = filename
            .strip_suffix(".tar.gz")
            .context("fixture archive name")?;
        let encoder = GzEncoder::new(File::create(dir.join(filename))?, Compression::fast());
        let mut tar = Builder::new(encoder);
        append(&mut tar, root, &[], 0o755, EntryType::Directory)?;
        for parent in files
            .keys()
            .filter_map(|rel| rel.rsplit_once('/').map(|(parent, _)| parent))
            .collect::<BTreeSet<_>>()
        {
            append(
                &mut tar,
                &format!("{root}/{parent}"),
                &[],
                0o755,
                EntryType::Directory,
            )?;
        }
        for (member, data) in files {
            let member_path = format!("{root}/{member}");
            let mode = if member == binary { 0o755 } else { 0o644 };
            if member == binary && matches!(fault, Fault::Symlink) {
                let mut header = Header::new_ustar();
                header.set_entry_type(EntryType::Symlink);
                header.set_size(0);
                tar.append_link(&mut header, &member_path, "/etc/passwd")?;
            } else if member == binary && matches!(fault, Fault::Traversal) {
                let mut header = Header::new_ustar();
                header.set_entry_type(EntryType::Regular);
                header.set_size(data.len() as u64);
                header.set_mode(mode);
                header.set_uid(0);
                header.set_gid(0);
                header.as_mut_bytes()[..9].copy_from_slice(b"../escape");
                header.set_cksum();
                tar.append(&header, data)?;
            } else {
                append(&mut tar, &member_path, data, mode, EntryType::Regular)?;
                if member == binary && matches!(fault, Fault::DuplicateTarMember) {
                    append(&mut tar, &member_path, data, mode, EntryType::Regular)?;
                }
            }
        }
        tar.into_inner()?.finish()?;
        Ok(())
    }

    fn fixture_release(dir: &Path, fault: Fault) -> Result<()> {
        use std::fmt::Write as _;

        let mut sums = String::new();
        for (filename, (name, arch)) in release_archives(VERSION) {
            let mutation = if filename == ALTERED_PACKAGE {
                fault
            } else {
                Fault::None
            };
            build_package(dir, &filename, name, arch, mutation)?;
            writeln!(sums, "{}  {filename}", sha256_file(&dir.join(&filename))?)?;
        }
        fs::write(dir.join(CHECKSUMS_FILE), sums)?;
        Ok(())
    }

    fn fixture_provenance(dir: &Path, release: &ReleaseSummary) -> Result<Value> {
        let subjects: Vec<_> = release.packages.iter().map(|(name, package)| {
            json!({"name": name, "digest": {"sha256": package.archive_sha256}})
        }).chain([json!({"name": CHECKSUMS_FILE, "digest": {"sha256": release.checksums_sha256}})]).collect();
        let repo = format!("https://github.com/{REPO}");
        let reference = format!("refs/tags/{TAG}");
        let signer = format!("{repo}/{WORKFLOW_PATH}@{reference}");
        let doc = json!([{
            "verificationResult": {
                "statement": {
                    "subject": subjects,
                    "predicateType": PREDICATE_TYPE,
                    "predicate": {
                        "buildDefinition": {
                            "buildType": BUILD_TYPE,
                            "externalParameters": {
                                "workflow": {"ref": reference, "repository": repo, "path": WORKFLOW_PATH}
                            },
                            "internalParameters": {"github": {"runner_environment": "github-hosted"}},
                            "resolvedDependencies": [{
                                "uri": format!("git+{repo}@{reference}"),
                                "digest": {"gitCommit": COMMIT}
                            }]
                        },
                        "runDetails": {"builder": {"id": signer}}
                    }
                },
                "signature": {"certificate": {
                    "subjectAlternativeName": signer, "buildSignerURI": signer,
                    "buildSignerDigest": COMMIT, "sourceRepositoryURI": repo,
                    "sourceRepositoryDigest": COMMIT, "sourceRepositoryRef": reference,
                    "runnerEnvironment": "github-hosted"
                }}
            }
        }]);
        let bytes = serde_json::to_vec(&doc)?;
        for name in release
            .packages
            .keys()
            .map(String::as_str)
            .chain([CHECKSUMS_FILE])
        {
            fs::write(dir.join(format!("{name}.json")), &bytes)?;
        }
        Ok(doc)
    }

    #[test]
    fn checks_all_dual_architecture_release_subjects() -> Result<()> {
        let assets = tempfile::tempdir()?;
        let attestations = tempfile::tempdir()?;
        fixture_release(assets.path(), Fault::None)?;
        let report = check_set(assets.path(), VERSION, TAG, COMMIT, REPO)?;
        fixture_provenance(attestations.path(), &report)?;
        check_provenance(
            assets.path(),
            attestations.path(),
            VERSION,
            TAG,
            COMMIT,
            REPO,
            &report,
        )?;
        Ok(())
    }

    #[test]
    fn rejects_runner_assets_and_missing_arm_archive() -> Result<()> {
        let assets = tempfile::tempdir()?;
        fixture_release(assets.path(), Fault::None)?;
        let runner = assets.path().join("obsr-native-runner-0.1.0-x86_64.tar.gz");
        fs::write(&runner, b"old runner")?;
        let err = check_set(assets.path(), VERSION, TAG, COMMIT, REPO).expect_err("runner asset");
        assert!(err.to_string().contains("unexpected asset"), "{err:#}");
        fs::remove_file(runner)?;
        fs::remove_file(assets.path().join(ALTERED_PACKAGE))?;
        let err =
            check_set(assets.path(), VERSION, TAG, COMMIT, REPO).expect_err("missing arm osc");
        assert!(
            err.to_string().contains("missing required assets"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_duplicate_or_incorrect_checksum() -> Result<()> {
        let assets = tempfile::tempdir()?;
        fixture_release(assets.path(), Fault::None)?;
        let path = assets.path().join(CHECKSUMS_FILE);
        let sums = fs::read_to_string(&path)?;
        let (first, rest) = sums.split_once('\n').context("checksum fixture")?;
        for (text, message) in [
            (rest.to_owned(), "must list all 4 archives"),
            (format!("{sums}{first}\n"), "duplicate entry"),
            (
                format!("{}{}\n{rest}", "0".repeat(64), &first[64..]),
                "digest mismatch",
            ),
        ] {
            fs::write(&path, text)?;
            let err = check_set(assets.path(), VERSION, TAG, COMMIT, REPO).expect_err(message);
            assert!(format!("{err:#}").contains(message), "{err:#}");
        }
        Ok(())
    }

    #[test]
    fn rejects_archives_with_wrong_identity_or_embedded_agent() -> Result<()> {
        for (fault, message) in [
            (Fault::Commit, "MANIFEST.json identity mismatch"),
            (Fault::HostIsa, "bin/osc: ELF architecture mismatch"),
            (Fault::AgentIsa, "embedded agent: ELF architecture mismatch"),
            (Fault::AgentDigest, "embedded agent digest mismatch"),
            (Fault::OutOfRangeAgent, "embedded agent is out of bounds"),
            (
                Fault::WritableAgent,
                "outside a readable non-writable PT_LOAD",
            ),
            (Fault::DynamicAgent, "embedded agent is not static"),
            (
                Fault::TruncatedAgentSegment,
                "embedded agent: segment is out of bounds",
            ),
            (Fault::MixedAgent, "worker and osc embedded agents differ"),
            (Fault::DuplicateTarMember, "duplicate tar member"),
            (Fault::RunnerPayload, "unexpected payload file"),
            (Fault::Symlink, "unsupported tar entry type"),
            (Fault::Traversal, "unsafe archive path"),
        ] {
            let assets = tempfile::tempdir()?;
            fixture_release(assets.path(), fault)?;
            let err = check_set(assets.path(), VERSION, TAG, COMMIT, REPO).expect_err(message);
            assert!(format!("{err:#}").contains(message), "{err:#}");
        }
        Ok(())
    }

    #[test]
    fn rejects_provenance_with_mixed_ref_commit_and_duplicate_subject() -> Result<()> {
        let assets = tempfile::tempdir()?;
        let attestations = tempfile::tempdir()?;
        fixture_release(assets.path(), Fault::None)?;
        let report = check_set(assets.path(), VERSION, TAG, COMMIT, REPO)?;
        let correct = fixture_provenance(attestations.path(), &report)?;
        let path = attestations.path().join(format!("{ALTERED_PACKAGE}.json"));
        let statement = "/0/verificationResult/statement";
        let workflow = format!("{statement}/predicate/buildDefinition/externalParameters/workflow");
        for (pointer, replacement, message) in [
            (
                format!("{workflow}/ref"),
                json!("refs/tags/v0.2.0"),
                "workflow provenance mismatch",
            ),
            (
                format!("{workflow}/repository"),
                json!("https://github.com/other/obsr"),
                "workflow provenance mismatch",
            ),
            (
                format!("{workflow}/path"),
                json!(".github/workflows/other.yml"),
                "workflow provenance mismatch",
            ),
            (
                format!(
                    "{statement}/predicate/buildDefinition/resolvedDependencies/0/digest/gitCommit"
                ),
                json!("f".repeat(40)),
                "resolvedDependencies must pin",
            ),
            (
                format!(
                    "{statement}/predicate/buildDefinition/internalParameters/github/runner_environment"
                ),
                json!("self-hosted"),
                "runner_environment must be github-hosted",
            ),
            (
                "/0/verificationResult/signature/certificate/runnerEnvironment".to_owned(),
                json!("self-hosted"),
                "certificate.runnerEnvironment mismatch",
            ),
            (
                format!("{statement}/subject/1"),
                correct
                    .pointer(&format!("{statement}/subject/0"))
                    .context("fixture subject")?
                    .clone(),
                "duplicate subject",
            ),
            (
                format!("{statement}/subject/0/digest/sha256"),
                json!("0".repeat(64)),
                "does not match the local release asset",
            ),
        ] {
            let mut changed = correct.clone();
            *changed
                .pointer_mut(&pointer)
                .context("fixture provenance field")? = replacement;
            fs::write(&path, serde_json::to_vec(&changed)?)?;
            let err = check_provenance(
                assets.path(),
                attestations.path(),
                VERSION,
                TAG,
                COMMIT,
                REPO,
                &report,
            )
            .expect_err(message);
            assert!(err.to_string().contains(message), "{err:#}");
        }
        Ok(())
    }
}
