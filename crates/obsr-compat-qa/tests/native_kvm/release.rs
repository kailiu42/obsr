//! Independent RFC-0009 black-box verifier for the x86_64 release set
//! (`obsr-worker`, `obsr-osc`, `obsr-native-runner`),
//! `SHA256SUMS`, and `gh attestation verify --format json` provenance records.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env,
    fmt::Write as _,
    fs::{self, File},
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tar::{Archive, EntryType};

const RELEASE_ARCH: &str = "x86_64";
const PACKAGES: [&str; 3] = ["obsr-native-runner", "obsr-osc", "obsr-worker"];
const CHECKSUMS_FILE: &str = "SHA256SUMS";
const MANIFEST_FILE: &str = "MANIFEST.json";
const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
const BUILD_TYPE: &str = "https://actions.github.io/buildtypes/workflow/v1";
const WORKFLOW_PATH: &str = ".github/workflows/release.yml";
const TRANSPORT: &str = "af-vsock-3lane-v1";

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CPIO_BYTES: u64 = 256 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 65_536;
const MAX_RECORD_BYTES: usize = 4096;

const EM_X86_64: u16 = 62;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageRecord {
    pub name: String,
    pub arch: String,
    pub archive_sha256: String,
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
    pub packages: BTreeMap<String, PackageRecord>,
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
    glibc: Option<String>,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerProfile {
    id: String,
    bootstrap_id: String,
    bootstrap_sha256: String,
    architecture: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RunnerProtocol {
    version: u64,
    transport: String,
    major: u64,
    minor_min: u64,
    minor_max: u64,
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_identity(version: &str, tag: &str, commit: &str, repo: &str) -> Result<()> {
    let parts: Vec<_> = version.split('.').collect();
    ensure!(
        parts.len() == 3
            && parts.iter().all(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && (part.len() == 1 || !part.starts_with('0'))
            }),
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
                && !name.is_empty()
                && !name.contains('/')
                && name != "."
                && name != ".."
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

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            break;
        }
        hasher.update(&buf[..count]);
    }
    Ok(hex_digest(&hasher.finalize()))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.file_type().is_file(),
        "expected regular file: {}",
        path.display()
    );
    ensure!(
        meta.len() <= limit,
        "file {} exceeds limit ({} > {limit} bytes)",
        path.display(),
        meta.len()
    );
    let file = File::open(path)?;
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit,
        "file {} grew past limit {limit}",
        path.display()
    );
    Ok(data)
}

fn validate_safe_rel_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && !path.starts_with('/')
            && !path.contains('\\')
            && !path.bytes().any(|b| b < 32 || b == 127)
            && path.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "unsafe archive path: {path:?}"
    );
    Ok(())
}

fn is_forbidden_runner_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let parts: Vec<_> = lower.split('/').collect();
    let leaf = parts.last().copied().unwrap_or("");
    parts
        .iter()
        .any(|part| matches!(*part, "boot" | "modules" | "init"))
        || [
            "vmlinuz",
            "vmlinux",
            "image",
            "bzimage",
            "zimage",
            "uimage",
            "initrd",
            "initramfs",
        ]
        .iter()
        .any(|prefix| leaf.starts_with(prefix))
        || leaf.ends_with(".ko")
        || leaf.contains(".ko.")
}

fn check_elf_arch(header: &[u8], label: &str) -> Result<()> {
    ensure!(
        header.len() >= 20,
        "ELF {label} is truncated ({} bytes)",
        header.len()
    );
    ensure!(&header[0..4] == b"\x7fELF", "{label} is not an ELF binary");
    ensure!(header[4] == 2, "{label} must be ELF64");
    ensure!(header[5] == 1, "{label} must be little-endian");
    let e_type = u16::from_le_bytes([header[16], header[17]]);
    ensure!(
        matches!(e_type, 2 | 3),
        "{label} must be an executable or PIE ELF (e_type={e_type})"
    );
    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    ensure!(
        e_machine == EM_X86_64,
        "ELF {label} architecture mismatch: e_machine={e_machine}, expected {EM_X86_64} ({RELEASE_ARCH})"
    );
    Ok(())
}

fn release_archives(version: &str) -> impl Iterator<Item = (String, &'static str)> + '_ {
    PACKAGES
        .into_iter()
        .map(move |pkg| (format!("{pkg}-{version}-{RELEASE_ARCH}.tar.gz"), pkg))
}

fn parse_checksums(
    path: &Path,
    expected_archives: &BTreeMap<String, &str>,
) -> Result<BTreeMap<String, String>> {
    let raw = read_bounded(path, MAX_CHECKSUMS_BYTES)?;
    let text = std::str::from_utf8(&raw).context("SHA256SUMS must be valid UTF-8")?;
    ensure!(
        text.ends_with('\n'),
        "SHA256SUMS must be newline-terminated"
    );
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        ensure!(line.len() > 66, "malformed SHA256SUMS line: {line:?}");
        let (digest, rest) = line.split_at(64);
        ensure!(
            is_lower_hex(digest, 64),
            "invalid SHA-256 digest in SHA256SUMS: {digest:?}"
        );
        let mut chars = rest.chars();
        let sep1 = chars.next();
        let sep2 = chars.next();
        ensure!(
            sep1 == Some(' ') && matches!(sep2, Some(' ') | Some('*')),
            "malformed separator in SHA256SUMS line: {line:?}"
        );
        let name = chars.as_str();
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
            "invalid filename in SHA256SUMS: {name:?}"
        );
        ensure!(
            expected_archives.contains_key(name),
            "unexpected package in SHA256SUMS: {name:?}"
        );
        ensure!(
            entries.insert(name.to_owned(), digest.to_owned()).is_none(),
            "duplicate entry in SHA256SUMS: {name:?}"
        );
    }
    ensure!(
        entries.len() == expected_archives.len(),
        "SHA256SUMS must list all {} archives, got {}",
        expected_archives.len(),
        entries.len()
    );
    Ok(entries)
}

fn parse_hex_u32(slice: &[u8]) -> Result<u32> {
    let text = std::str::from_utf8(slice).context("invalid newc hex header")?;
    u32::from_str_radix(text, 16).context("invalid newc hex field")
}

fn check_runner_cpio(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() as u64 <= MAX_CPIO_BYTES,
        "native-runner.cpio exceeds {MAX_CPIO_BYTES} bytes"
    );
    let mut offset = 0usize;
    let mut seen = HashSet::new();
    let mut profile_count = 0usize;
    let mut protocol_count = 0usize;
    let mut runner_checked = false;
    let mut saw_trailer = false;

    while offset < bytes.len() {
        ensure!(
            offset + 110 <= bytes.len(),
            "truncated newc header in native-runner.cpio"
        );
        let header = &bytes[offset..offset + 110];
        ensure!(
            &header[0..6] == b"070701",
            "native-runner.cpio must be uncompressed newc (070701)"
        );
        let mode = parse_hex_u32(&header[14..22])?;
        let filesize = parse_hex_u32(&header[54..62])? as usize;
        let namesize = parse_hex_u32(&header[94..102])? as usize;
        ensure!(
            (2..=4096).contains(&namesize),
            "invalid newc namesize {namesize}"
        );
        offset += 110;
        ensure!(offset + namesize <= bytes.len(), "truncated newc filename");
        let raw_name = &bytes[offset..offset + namesize];
        ensure!(
            raw_name.last() == Some(&0) && !raw_name[..namesize - 1].contains(&0),
            "invalid newc NUL-terminated name"
        );
        let name =
            std::str::from_utf8(&raw_name[..namesize - 1]).context("non-UTF-8 newc entry name")?;
        offset += namesize;
        let name_pad = (4 - ((110 + namesize) % 4)) % 4;
        ensure!(
            offset + name_pad <= bytes.len()
                && bytes[offset..offset + name_pad].iter().all(|&b| b == 0),
            "invalid newc name padding"
        );
        offset += name_pad;

        ensure!(
            offset + filesize <= bytes.len(),
            "truncated newc payload for {name:?}"
        );
        let data = &bytes[offset..offset + filesize];
        offset += filesize;
        let data_pad = (4 - (filesize % 4)) % 4;
        ensure!(
            offset + data_pad <= bytes.len()
                && bytes[offset..offset + data_pad].iter().all(|&b| b == 0),
            "invalid newc data padding for {name:?}"
        );
        offset += data_pad;

        if name == "TRAILER!!!" {
            ensure!(
                filesize == 0 && offset == bytes.len(),
                "invalid newc trailer or trailing bytes after TRAILER!!!"
            );
            saw_trailer = true;
            break;
        }

        ensure!(
            seen.len() < MAX_ENTRIES,
            "native-runner.cpio exceeds {MAX_ENTRIES} entries"
        );
        ensure!(
            seen.insert(name.to_owned()),
            "duplicate newc entry: {name:?}"
        );

        if name != "." {
            validate_safe_rel_path(name)?;
            ensure!(
                !is_forbidden_runner_path(name),
                "forbidden kernel/initrd/boot/module/init entry in native-runner.cpio: {name:?}"
            );
        }

        let file_type = mode & 0o170000;
        let is_reg = file_type == 0o100000;
        match name {
            "obsr/profile" => {
                ensure!(
                    is_reg && !data.is_empty() && data.len() <= MAX_RECORD_BYTES,
                    "obsr/profile must be a regular file <= {MAX_RECORD_BYTES} bytes"
                );
                let profile: RunnerProfile =
                    serde_json::from_slice(data).context("parse obsr/profile JSON")?;
                ensure!(
                    profile.architecture == RELEASE_ARCH,
                    "obsr/profile architecture {:?} does not match package arch {RELEASE_ARCH:?}",
                    profile.architecture
                );
                ensure!(
                    !profile.id.is_empty()
                        && !profile.bootstrap_id.is_empty()
                        && is_lower_hex(&profile.bootstrap_sha256, 64),
                    "invalid obsr/profile fields"
                );
                profile_count += 1;
            }
            "obsr/protocol" => {
                ensure!(
                    is_reg && !data.is_empty() && data.len() <= MAX_RECORD_BYTES,
                    "obsr/protocol must be a regular file <= {MAX_RECORD_BYTES} bytes"
                );
                let protocol: RunnerProtocol =
                    serde_json::from_slice(data).context("parse obsr/protocol JSON")?;
                let expected = RunnerProtocol {
                    version: 1,
                    transport: TRANSPORT.to_owned(),
                    major: 1,
                    minor_min: 0,
                    minor_max: 0,
                };
                ensure!(
                    protocol == expected,
                    "obsr/protocol mismatch: got {protocol:?}, expected {expected:?}"
                );
                protocol_count += 1;
            }
            "obsr/runner" => {
                ensure!(
                    is_reg && (mode & 0o111) != 0,
                    "obsr/runner must be an executable regular file"
                );
                check_elf_arch(data, "obsr/runner")?;
                runner_checked = true;
            }
            _ => {}
        }
    }

    ensure!(saw_trailer, "native-runner.cpio missing TRAILER!!!");
    ensure!(
        profile_count == 1,
        "native-runner.cpio must contain exactly one obsr/profile, found {profile_count}"
    );
    ensure!(
        protocol_count == 1,
        "native-runner.cpio must contain exactly one obsr/protocol, found {protocol_count}"
    );
    ensure!(
        runner_checked,
        "native-runner.cpio missing obsr/runner executable"
    );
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
    id: &ReleaseIdentity<'_>,
    archive_sha256: String,
) -> Result<PackageRecord> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let expected_root = format!("{name}-{}-{RELEASE_ARCH}", id.version);

    let mut files = BTreeMap::new();
    let mut seen_paths = HashSet::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut host_elf_header: Option<Vec<u8>> = None;
    let mut runner_cpio_bytes: Option<Vec<u8>> = None;

    let host_binary = match name {
        "obsr-worker" => Some("bin/obsr-worker"),
        "obsr-osc" => Some("bin/osc"),
        _ => None,
    };

    for entry in archive.entries().context("read tar entries")? {
        let mut entry = entry.context("read tar header")?;
        entry_count += 1;
        ensure!(
            entry_count <= MAX_ENTRIES,
            "archive {} exceeds {MAX_ENTRIES} entries",
            path.display()
        );
        let entry_type = entry.header().entry_type();
        ensure!(
            matches!(entry_type, EntryType::Directory | EntryType::Regular),
            "unsupported tar entry type {entry_type:?} in {}",
            path.display()
        );
        let (trimmed, rel) = {
            let raw_path = entry.path_bytes();
            let raw_str = std::str::from_utf8(&raw_path).context("non-UTF-8 tar path")?;
            let trimmed = raw_str.trim_end_matches('/');
            validate_safe_rel_path(trimmed)?;
            let rel = if trimmed == expected_root {
                String::new()
            } else if let Some(rest) = trimmed.strip_prefix(&format!("{expected_root}/")) {
                rest.to_owned()
            } else {
                bail!(
                    "tar entry {trimmed:?} is outside single top-level directory {expected_root:?}"
                );
            };
            (trimmed.to_owned(), rel)
        };
        let rel = rel.as_str();
        ensure!(
            seen_paths.insert(rel.to_owned()),
            "duplicate tar entry: {trimmed:?}"
        );
        if entry_type == EntryType::Directory {
            ensure!(
                entry.size() == 0,
                "directory entry {trimmed:?} has nonzero size"
            );
            continue;
        }
        ensure!(
            !rel.is_empty(),
            "top-level entry {expected_root:?} must be a directory"
        );
        if name == "obsr-native-runner" {
            ensure!(
                !is_forbidden_runner_path(rel),
                "runner archive contains forbidden host kernel/initrd/boot file: {rel:?}"
            );
        }

        let size = entry.size();
        total_bytes = total_bytes
            .checked_add(size)
            .context("archive uncompressed size overflow")?;
        ensure!(
            total_bytes <= MAX_ARCHIVE_BYTES,
            "archive {} exceeds uncompressed limit {MAX_ARCHIVE_BYTES}",
            path.display()
        );

        let mut hasher = Sha256::new();
        let mut captured: Option<Vec<u8>> = if rel == MANIFEST_FILE {
            ensure!(
                size <= MAX_METADATA_BYTES,
                "MANIFEST.json exceeds {MAX_METADATA_BYTES} bytes"
            );
            Some(Vec::with_capacity(size as usize))
        } else if name == "obsr-native-runner" && rel == "native-runner.cpio" {
            ensure!(
                size <= MAX_CPIO_BYTES,
                "native-runner.cpio exceeds {MAX_CPIO_BYTES} bytes"
            );
            Some(Vec::with_capacity(size as usize))
        } else if host_binary == Some(rel) {
            Some(Vec::with_capacity(64))
        } else {
            None
        };

        let mut buf = [0u8; 64 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let read = entry.read(&mut buf[..to_read])?;
            ensure!(read > 0, "truncated tar entry {rel:?}");
            let chunk = &buf[..read];
            hasher.update(chunk);
            if let Some(target) = captured.as_mut() {
                if host_binary == Some(rel) {
                    if target.len() < 64 {
                        let need = (64 - target.len()).min(chunk.len());
                        target.extend_from_slice(&chunk[..need]);
                    }
                } else {
                    target.extend_from_slice(chunk);
                }
            }
            remaining -= read as u64;
        }
        let mut extra = [0u8; 1];
        ensure!(
            entry.read(&mut extra)? == 0,
            "tar entry {rel:?} exceeded declared size"
        );

        let digest = hex_digest(&hasher.finalize());
        if rel == MANIFEST_FILE {
            manifest_bytes = captured;
        } else {
            if host_binary == Some(rel) {
                host_elf_header = captured;
            } else if name == "obsr-native-runner" && rel == "native-runner.cpio" {
                runner_cpio_bytes = captured;
            }
            files.insert(rel.to_owned(), digest);
        }
    }

    let manifest_raw = manifest_bytes.context("archive missing MANIFEST.json")?;
    let manifest: PackageManifest =
        serde_json::from_slice(&manifest_raw).context("parse MANIFEST.json")?;
    ensure!(
        manifest.name == name
            && manifest.version == id.version
            && manifest.arch == RELEASE_ARCH
            && manifest.repo == id.repo
            && manifest.tag == id.tag
            && manifest.commit == id.commit,
        "MANIFEST.json identity mismatch in {expected_root}: got {}/{}/{}/{}/{}/{}",
        manifest.name,
        manifest.version,
        manifest.arch,
        manifest.repo,
        manifest.tag,
        manifest.commit
    );
    ensure!(
        manifest.files == files,
        "MANIFEST.json file inventory or digests do not match archive contents in {expected_root}"
    );

    if let Some(binary) = host_binary {
        ensure!(
            manifest.glibc.as_deref().is_some_and(|v| !v.is_empty()),
            "{expected_root}: host binary package must record glibc floor in MANIFEST.json"
        );
        let header = host_elf_header
            .with_context(|| format!("{expected_root} missing required host binary {binary}"))?;
        check_elf_arch(&header, binary)?;
    } else {
        ensure!(
            manifest.glibc.is_none(),
            "{expected_root}: runner package must have glibc=null in MANIFEST.json"
        );
        let cpio = runner_cpio_bytes
            .with_context(|| format!("{expected_root} missing native-runner.cpio"))?;
        check_runner_cpio(&cpio)?;
    }

    Ok(PackageRecord {
        name: name.to_owned(),
        arch: RELEASE_ARCH.to_owned(),
        archive_sha256,
        files,
    })
}

pub fn check_set(
    dir: &Path,
    version: &str,
    tag: &str,
    commit: &str,
    repo: &str,
) -> Result<ReleaseSummary> {
    validate_identity(version, tag, commit, repo)?;
    let expected_archives: BTreeMap<_, _> = release_archives(version).collect();
    let optional_bundle = format!("obsr-{version}.sigstore.json");

    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF-8 filename in release directory"))?;
        let meta = fs::symlink_metadata(entry.path())?;
        ensure!(
            meta.file_type().is_file(),
            "release directory entry {name:?} must be a regular file"
        );
        actual.insert(name);
    }

    let missing: Vec<_> = std::iter::once(CHECKSUMS_FILE)
        .chain(expected_archives.keys().map(String::as_str))
        .filter(|name| !actual.contains(*name))
        .collect();
    ensure!(
        missing.is_empty(),
        "release directory missing required assets: {missing:?}"
    );
    let unexpected: Vec<_> = actual
        .iter()
        .filter(|name| {
            name.as_str() != CHECKSUMS_FILE
                && *name != &optional_bundle
                && !expected_archives.contains_key(*name)
        })
        .collect();
    ensure!(
        unexpected.is_empty(),
        "release directory contains unexpected assets: {unexpected:?}"
    );

    let checksums_path = dir.join(CHECKSUMS_FILE);
    let checksums = parse_checksums(&checksums_path, &expected_archives)?;
    let checksums_sha256 = sha256_file(&checksums_path)?;

    let id = ReleaseIdentity {
        version,
        tag,
        commit,
        repo,
    };
    let mut packages = BTreeMap::new();
    for (filename, pkg) in expected_archives {
        let archive_path = dir.join(&filename);
        let actual_sha = sha256_file(&archive_path)?;
        let expected_sha = checksums
            .get(&filename)
            .with_context(|| format!("missing {filename} in SHA256SUMS"))?;
        ensure!(
            actual_sha == *expected_sha,
            "SHA256SUMS digest mismatch for {filename}: expected {expected_sha}, got {actual_sha}"
        );
        let record = check_archive(&archive_path, pkg, &id, actual_sha)
            .with_context(|| format!("verify archive {filename}"))?;
        packages.insert(filename, record);
    }

    Ok(ReleaseSummary {
        version: version.to_owned(),
        tag: tag.to_owned(),
        commit: commit.to_owned(),
        repo: repo.to_owned(),
        checksums_sha256,
        packages,
    })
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
    validate_identity(version, tag, commit, repo)?;
    ensure!(
        summary.packages.len() == PACKAGES.len(),
        "expected {} {RELEASE_ARCH} release packages, got {}",
        PACKAGES.len(),
        summary.packages.len()
    );
    let mut expected_subjects = BTreeMap::new();
    for (name, _) in release_archives(version) {
        let record = summary
            .packages
            .get(&name)
            .with_context(|| format!("release summary is missing package {name}"))?;
        let local_sha = sha256_file(&dir.join(&name))?;
        ensure!(
            local_sha == record.archive_sha256,
            "local file {name} changed after check_set"
        );
        expected_subjects.insert(name, local_sha);
    }
    let local_checksums = sha256_file(&dir.join(CHECKSUMS_FILE))?;
    ensure!(
        local_checksums == summary.checksums_sha256,
        "SHA256SUMS changed after check_set"
    );
    expected_subjects.insert(CHECKSUMS_FILE.to_owned(), local_checksums);

    let repo_url = format!("https://github.com/{repo}");
    let expected_ref = format!("refs/tags/{tag}");
    let expected_signer = format!("{repo_url}/{WORKFLOW_PATH}@{expected_ref}");

    for (subject_name, subject_sha) in &expected_subjects {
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
        let verified = results[0]
            .get("verificationResult")
            .with_context(|| format!("{subject_name}: missing verificationResult"))?;
        let statement = verified
            .get("statement")
            .with_context(|| format!("{subject_name}: missing statement"))?;
        let cert = verified
            .pointer("/signature/certificate")
            .and_then(Value::as_object)
            .with_context(|| format!("{subject_name}: missing signature.certificate"))?;

        ensure!(
            statement.get("predicateType").and_then(Value::as_str) == Some(PREDICATE_TYPE),
            "{subject_name}: predicateType must be {PREDICATE_TYPE}"
        );

        let signed_subjects = statement
            .get("subject")
            .and_then(Value::as_array)
            .with_context(|| format!("{subject_name}: missing statement.subject"))?;
        let mut seen_subjects = BTreeMap::new();
        for item in signed_subjects {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .with_context(|| format!("{subject_name}: malformed subject name"))?;
            let digest = item
                .pointer("/digest/sha256")
                .and_then(Value::as_str)
                .with_context(|| format!("{subject_name}: malformed subject sha256"))?;
            ensure!(
                seen_subjects
                    .insert(name.to_owned(), digest.to_owned())
                    .is_none(),
                "{subject_name}: duplicate subject {name:?} in statement"
            );
        }
        ensure!(
            seen_subjects.get(subject_name).map(String::as_str) == Some(subject_sha.as_str()),
            "{subject_name}: statement does not bind local sha256 {subject_sha}"
        );
        ensure!(
            seen_subjects == expected_subjects,
            "{subject_name}: statement subject inventory does not match the local release assets"
        );

        let predicate = statement
            .get("predicate")
            .with_context(|| format!("{subject_name}: missing predicate"))?;
        let build_def = predicate
            .get("buildDefinition")
            .with_context(|| format!("{subject_name}: missing buildDefinition"))?;
        ensure!(
            build_def.get("buildType").and_then(Value::as_str) == Some(BUILD_TYPE),
            "{subject_name}: buildType must be {BUILD_TYPE}"
        );

        let workflow = build_def
            .pointer("/externalParameters/workflow")
            .and_then(Value::as_object)
            .with_context(|| format!("{subject_name}: missing externalParameters.workflow"))?;
        ensure!(
            workflow.get("ref").and_then(Value::as_str) == Some(expected_ref.as_str())
                && workflow.get("repository").and_then(Value::as_str) == Some(repo_url.as_str())
                && workflow.get("path").and_then(Value::as_str) == Some(WORKFLOW_PATH),
            "{subject_name}: workflow provenance mismatch"
        );

        let deps = build_def
            .get("resolvedDependencies")
            .and_then(Value::as_array)
            .with_context(|| format!("{subject_name}: missing resolvedDependencies"))?;
        let expected_uri = format!("git+{repo_url}@{expected_ref}");
        ensure!(
            deps.len() == 1
                && deps[0].get("uri").and_then(Value::as_str) == Some(expected_uri.as_str())
                && deps[0].pointer("/digest/gitCommit").and_then(Value::as_str) == Some(commit),
            "{subject_name}: resolvedDependencies must pin {expected_uri} at {commit}"
        );

        let runner_env = build_def
            .pointer("/internalParameters/github/runner_environment")
            .and_then(Value::as_str);
        ensure!(
            runner_env == Some("github-hosted"),
            "{subject_name}: runner_environment must be github-hosted (not self-hosted), got {runner_env:?}"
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
        .map(PathBuf::from)
        .unwrap_or_else(|| attestations.join("release.json"));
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
    const EM_AARCH64: u16 = 183;

    fn fake_elf(arch: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        let machine = match arch {
            "x86_64" => EM_X86_64,
            "aarch64" => EM_AARCH64,
            _ => 0,
        };
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    fn append_newc(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
        let namesize = name.len() + 1;
        let header = format!(
            "070701{ino:08x}{mode:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{namesize:08x}00000000",
            data.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        let name_pad = (4 - ((110 + namesize) % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, name_pad));
        out.extend_from_slice(data);
        let data_pad = (4 - (data.len() % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, data_pad));
    }

    fn fake_cpio(
        profile_arch: &str,
        runner_arch: &str,
        extra_entry: Option<(&str, &[u8])>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let profile = json!({
            "id": "obsr-leap-15.6",
            "bootstrap_id": "boot-1",
            "bootstrap_sha256": "a".repeat(64),
            "architecture": profile_arch,
        })
        .to_string();
        let protocol = json!({
            "version": 1,
            "transport": TRANSPORT,
            "major": 1,
            "minor_min": 0,
            "minor_max": 0,
        })
        .to_string();
        append_newc(&mut out, 1, 0o040755, ".", &[]);
        append_newc(&mut out, 2, 0o040755, "obsr", &[]);
        append_newc(&mut out, 3, 0o100644, "obsr/profile", profile.as_bytes());
        append_newc(&mut out, 4, 0o100644, "obsr/protocol", protocol.as_bytes());
        append_newc(&mut out, 5, 0o100755, "obsr/runner", &fake_elf(runner_arch));
        if let Some((name, data)) = extra_entry {
            append_newc(&mut out, 6, 0o100644, name, data);
        }
        append_newc(&mut out, 0, 0, "TRAILER!!!", &[]);
        out
    }

    fn write_tar_gz(path: &Path, root: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        let file = File::create(path)?;
        let enc = GzEncoder::new(file, Compression::fast());
        let mut tar = Builder::new(enc);
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        for rel in files.keys() {
            let mut cur = rel.as_str();
            while let Some((parent, _)) = cur.rsplit_once('/') {
                dirs.insert(parent.to_owned());
                cur = parent;
            }
        }
        for dir in dirs {
            let full = if dir.is_empty() {
                root.to_owned()
            } else {
                format!("{root}/{dir}")
            };
            let mut header = Header::new_ustar();
            header.set_entry_type(EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_cksum();
            tar.append_data(&mut header, full, io::empty())?;
        }
        for (rel, data) in files {
            let full = format!("{root}/{rel}");
            let mut header = Header::new_ustar();
            header.set_entry_type(EntryType::Regular);
            header.set_mode(if rel.starts_with("bin/") {
                0o755
            } else {
                0o644
            });
            header.set_size(data.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, full, data.as_slice())?;
        }
        tar.into_inner()?.finish()?;
        Ok(())
    }

    struct PkgOverride<'a> {
        manifest_version: &'a str,
        manifest_commit: &'a str,
        elf_arch: &'a str,
        profile_arch: &'a str,
        corrupt_manifest_digest: bool,
        extra_file: Option<(&'a str, Vec<u8>)>,
    }

    impl<'a> PkgOverride<'a> {
        fn normal(arch: &'a str) -> Self {
            Self {
                manifest_version: VERSION,
                manifest_commit: COMMIT,
                elf_arch: arch,
                profile_arch: arch,
                corrupt_manifest_digest: false,
                extra_file: None,
            }
        }
    }

    fn build_package(dir: &Path, pkg: &str, arch: &str, ov: &PkgOverride<'_>) -> Result<String> {
        let filename = format!("{pkg}-{VERSION}-{arch}.tar.gz");
        let root = format!("{pkg}-{VERSION}-{arch}");
        let mut payload = BTreeMap::new();
        let glibc = match pkg {
            "obsr-worker" => {
                payload.insert("bin/obsr-worker".to_owned(), fake_elf(ov.elf_arch));
                payload.insert("worker.example.yaml".to_owned(), b"build: {}\n".to_vec());
                Some("2.38")
            }
            "obsr-osc" => {
                payload.insert("bin/osc".to_owned(), fake_elf(ov.elf_arch));
                Some("2.38")
            }
            "obsr-native-runner" => {
                payload.insert(
                    "native-runner.cpio".to_owned(),
                    fake_cpio(ov.profile_arch, ov.elf_arch, None),
                );
                payload.insert("NOTICE".to_owned(), b"notice\n".to_vec());
                None
            }
            _ => bail!("unknown pkg {pkg}"),
        };
        if let Some((rel, bytes)) = &ov.extra_file {
            payload.insert((*rel).to_owned(), bytes.clone());
        }
        let mut manifest_files = BTreeMap::new();
        for (rel, data) in &payload {
            let mut digest = hex_digest(&Sha256::digest(data));
            if ov.corrupt_manifest_digest && rel != "NOTICE" {
                digest = "0".repeat(64);
            }
            manifest_files.insert(rel.clone(), digest);
        }
        let manifest = json!({
            "name": pkg,
            "version": ov.manifest_version,
            "arch": arch,
            "repo": REPO,
            "tag": TAG,
            "commit": ov.manifest_commit,
            "glibc": glibc,
            "files": manifest_files,
        });
        payload.insert(
            MANIFEST_FILE.to_owned(),
            serde_json::to_vec_pretty(&manifest)?,
        );
        let archive_path = dir.join(&filename);
        write_tar_gz(&archive_path, &root, &payload)?;
        Ok(filename)
    }

    fn write_checksums(dir: &Path) -> Result<()> {
        let mut lines = String::new();
        for (name, _) in release_archives(VERSION) {
            let digest = sha256_file(&dir.join(&name))?;
            let _ = writeln!(&mut lines, "{digest}  {name}");
        }
        fs::write(dir.join(CHECKSUMS_FILE), lines)?;
        Ok(())
    }

    fn build_valid_release(dir: &Path) -> Result<()> {
        for pkg in PACKAGES {
            build_package(dir, pkg, RELEASE_ARCH, &PkgOverride::normal(RELEASE_ARCH))?;
        }
        write_checksums(dir)
    }

    struct ProvSpec<'a> {
        repo: &'a str,
        tag: &'a str,
        commit: &'a str,
        workflow: &'a str,
        runner_env: &'a str,
    }

    fn write_provenance(
        dir: &Path,
        att_dir: &Path,
        summary: &ReleaseSummary,
        spec: &ProvSpec<'_>,
    ) -> Result<()> {
        let ProvSpec {
            repo,
            tag,
            commit,
            workflow,
            runner_env,
        } = *spec;
        let mut subjects = Vec::new();
        for (name, rec) in &summary.packages {
            subjects.push(json!({"name": name, "digest": {"sha256": rec.archive_sha256}}));
        }
        let checksums_sha = sha256_file(&dir.join(CHECKSUMS_FILE))?;
        subjects.push(json!({"name": CHECKSUMS_FILE, "digest": {"sha256": checksums_sha}}));

        let repo_url = format!("https://github.com/{repo}");
        let ref_name = format!("refs/tags/{tag}");
        let signer = format!("{repo_url}/{workflow}@{ref_name}");
        let doc = json!([{
            "verificationResult": {
                "statement": {
                    "subject": subjects,
                    "predicateType": PREDICATE_TYPE,
                    "predicate": {
                        "buildDefinition": {
                            "buildType": BUILD_TYPE,
                            "externalParameters": {
                                "workflow": {
                                    "ref": ref_name,
                                    "repository": repo_url,
                                    "path": workflow,
                                }
                            },
                            "internalParameters": {
                                "github": {
                                    "runner_environment": runner_env,
                                }
                            },
                            "resolvedDependencies": [{
                                "uri": format!("git+{repo_url}@{ref_name}"),
                                "digest": {"gitCommit": commit},
                            }]
                        },
                        "runDetails": {
                            "builder": {"id": signer}
                        }
                    }
                },
                "signature": {
                    "certificate": {
                        "subjectAlternativeName": signer,
                        "buildSignerURI": signer,
                        "buildSignerDigest": commit,
                        "sourceRepositoryURI": repo_url,
                        "sourceRepositoryDigest": commit,
                        "sourceRepositoryRef": ref_name,
                        "runnerEnvironment": runner_env,
                    }
                }
            }
        }]);
        let bytes = serde_json::to_vec_pretty(&doc)?;
        for name in summary
            .packages
            .keys()
            .map(String::as_str)
            .chain(std::iter::once(CHECKSUMS_FILE))
        {
            fs::write(att_dir.join(format!("{name}.json")), &bytes)?;
        }
        Ok(())
    }

    #[test]
    fn valid_x86_64_release_and_provenance_pass() -> Result<()> {
        let rel = tempfile::tempdir()?;
        let att = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let summary = check_set(rel.path(), VERSION, TAG, COMMIT, REPO)?;
        assert_eq!(
            summary
                .packages
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "obsr-native-runner-0.1.0-x86_64.tar.gz",
                "obsr-osc-0.1.0-x86_64.tar.gz",
                "obsr-worker-0.1.0-x86_64.tar.gz",
            ]
        );
        write_provenance(
            rel.path(),
            att.path(),
            &summary,
            &ProvSpec {
                repo: REPO,
                tag: TAG,
                commit: COMMIT,
                workflow: WORKFLOW_PATH,
                runner_env: "github-hosted",
            },
        )?;
        check_provenance(rel.path(), att.path(), VERSION, TAG, COMMIT, REPO, &summary)?;
        Ok(())
    }

    #[test]
    fn rejects_missing_or_extra_release_assets() -> Result<()> {
        let rel = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let arm = build_package(
            rel.path(),
            "obsr-osc",
            "aarch64",
            &PkgOverride::normal("aarch64"),
        )?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("extra ARM archive");
        assert!(err.to_string().contains("unexpected assets"), "{err:#}");
        fs::remove_file(rel.path().join(arm))?;

        fs::remove_file(rel.path().join("obsr-osc-0.1.0-x86_64.tar.gz"))?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("missing osc");
        assert!(
            err.to_string().contains("missing required assets"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_mixed_version_commit_arch_and_manifest_digest() -> Result<()> {
        for (label, pkg, ov, needle) in [
            (
                "mixed version",
                "obsr-worker",
                PkgOverride {
                    manifest_version: "0.2.0",
                    ..PkgOverride::normal("x86_64")
                },
                "MANIFEST.json identity mismatch",
            ),
            (
                "mixed commit",
                "obsr-osc",
                PkgOverride {
                    manifest_commit: "ffffffffffffffffffffffffffffffffffffffff",
                    ..PkgOverride::normal("x86_64")
                },
                "MANIFEST.json identity mismatch",
            ),
            (
                "swapped binary arch",
                "obsr-worker",
                PkgOverride {
                    elf_arch: "aarch64",
                    ..PkgOverride::normal("x86_64")
                },
                "architecture mismatch",
            ),
            (
                "swapped runner profile arch",
                "obsr-native-runner",
                PkgOverride {
                    profile_arch: "aarch64",
                    ..PkgOverride::normal("x86_64")
                },
                "obsr/profile architecture",
            ),
            (
                "swapped guest runner binary arch",
                "obsr-native-runner",
                PkgOverride {
                    elf_arch: "aarch64",
                    ..PkgOverride::normal("x86_64")
                },
                "ELF obsr/runner architecture mismatch",
            ),
            (
                "corrupt manifest digest",
                "obsr-osc",
                PkgOverride {
                    corrupt_manifest_digest: true,
                    ..PkgOverride::normal("x86_64")
                },
                "MANIFEST.json file inventory or digests",
            ),
            (
                "runner with host kernel",
                "obsr-native-runner",
                PkgOverride {
                    extra_file: Some(("boot/vmlinuz", b"kernel".to_vec())),
                    ..PkgOverride::normal("x86_64")
                },
                "forbidden host kernel",
            ),
        ] {
            let rel = tempfile::tempdir()?;
            build_valid_release(rel.path())?;
            build_package(rel.path(), pkg, RELEASE_ARCH, &ov)?;
            write_checksums(rel.path())?;
            let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err(label);
            assert!(format!("{err:#}").contains(needle), "{label}: {err:#}");
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_checksums() -> Result<()> {
        let rel = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let sums = fs::read_to_string(rel.path().join(CHECKSUMS_FILE))?;

        // Extra ARM archive in the checksum inventory
        fs::write(
            rel.path().join(CHECKSUMS_FILE),
            format!("{sums}{}  obsr-osc-0.1.0-aarch64.tar.gz\n", "a".repeat(64)),
        )?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("extra checksum");
        assert!(
            err.to_string().contains("unexpected package in SHA256SUMS"),
            "{err:#}"
        );

        // Missing line
        let (_, fewer) = sums.split_once('\n').context("first checksum line")?;
        fs::write(rel.path().join(CHECKSUMS_FILE), fewer)?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("missing checksum");
        assert!(
            err.to_string()
                .contains("SHA256SUMS must list all 3 archives"),
            "{err:#}"
        );

        // Digest mismatch
        let corrupted = format!(
            "{}  obsr-native-runner-0.1.0-x86_64.tar.gz\n{fewer}",
            "0".repeat(64),
        );
        fs::write(rel.path().join(CHECKSUMS_FILE), corrupted)?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("digest mismatch");
        assert!(
            err.to_string().contains("SHA256SUMS digest mismatch"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_tar_path_traversal_and_symlinks() -> Result<()> {
        let rel = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let target = rel.path().join("obsr-osc-0.1.0-x86_64.tar.gz");
        {
            let file = File::create(&target)?;
            let enc = GzEncoder::new(file, Compression::fast());
            let mut tar = Builder::new(enc);
            let mut header = Header::new_ustar();
            header.set_entry_type(EntryType::Symlink);
            header.set_mode(0o777);
            header.set_size(0);
            tar.append_link(&mut header, "obsr-osc-0.1.0-x86_64/bin/osc", "/etc/passwd")?;
            tar.into_inner()?.finish()?;
        }
        write_checksums(rel.path())?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("symlink in tar");
        assert!(
            format!("{err:#}").contains("unsupported tar entry type"),
            "{err:#}"
        );

        {
            let file = File::create(&target)?;
            let enc = GzEncoder::new(file, Compression::fast());
            let mut tar = Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(1);
            header.as_mut_bytes()[..9].copy_from_slice(b"../escape");
            header.set_cksum();
            tar.append(&header, &b"x"[..])?;
            tar.into_inner()?.finish()?;
        }
        write_checksums(rel.path())?;
        let err = check_set(rel.path(), VERSION, TAG, COMMIT, REPO).expect_err("path traversal");
        assert!(
            format!("{err:#}").contains("unsafe archive path"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_additional_arm_provenance_subject() -> Result<()> {
        let rel = tempfile::tempdir()?;
        let att = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let summary = check_set(rel.path(), VERSION, TAG, COMMIT, REPO)?;
        write_provenance(
            rel.path(),
            att.path(),
            &summary,
            &ProvSpec {
                repo: REPO,
                tag: TAG,
                commit: COMMIT,
                workflow: WORKFLOW_PATH,
                runner_env: "github-hosted",
            },
        )?;
        let path = att.path().join("SHA256SUMS.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&path)?)?;
        doc.pointer_mut("/0/verificationResult/statement/subject")
            .and_then(Value::as_array_mut)
            .context("fixture statement subjects")?
            .push(json!({
                "name": "obsr-worker-0.1.0-aarch64.tar.gz",
                "digest": {"sha256": "a".repeat(64)},
            }));
        fs::write(path, serde_json::to_vec(&doc)?)?;
        let err = check_provenance(rel.path(), att.path(), VERSION, TAG, COMMIT, REPO, &summary)
            .expect_err("extra ARM subject");
        assert!(
            err.to_string().contains("statement subject inventory"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_provenance_repo_tag_workflow_or_self_hosted() -> Result<()> {
        let rel = tempfile::tempdir()?;
        build_valid_release(rel.path())?;
        let summary = check_set(rel.path(), VERSION, TAG, COMMIT, REPO)?;

        for (label, repo, tag, commit, workflow, runner_env) in [
            (
                "wrong repo",
                "evil/obsr",
                TAG,
                COMMIT,
                WORKFLOW_PATH,
                "github-hosted",
            ),
            (
                "wrong tag",
                REPO,
                "v0.9.9",
                COMMIT,
                WORKFLOW_PATH,
                "github-hosted",
            ),
            (
                "wrong commit",
                REPO,
                TAG,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                WORKFLOW_PATH,
                "github-hosted",
            ),
            (
                "wrong workflow",
                REPO,
                TAG,
                COMMIT,
                ".github/workflows/ci.yml",
                "github-hosted",
            ),
            (
                "self-hosted",
                REPO,
                TAG,
                COMMIT,
                WORKFLOW_PATH,
                "self-hosted",
            ),
        ] {
            let att = tempfile::tempdir()?;
            write_provenance(
                rel.path(),
                att.path(),
                &summary,
                &ProvSpec {
                    repo,
                    tag,
                    commit,
                    workflow,
                    runner_env,
                },
            )?;
            let err =
                check_provenance(rel.path(), att.path(), VERSION, TAG, COMMIT, REPO, &summary)
                    .expect_err(label);
            assert!(!err.to_string().is_empty(), "{label}");
        }
        Ok(())
    }
}
