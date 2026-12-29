// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded APK v2 gzip members. The signature's framing is checked, but trust
//! comes from an independently pinned input digest, not a key from the package.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use flate2::bufread::GzDecoder;
use md5::Md5;
use sha2::{Digest as _, Sha256};

use crate::core::alpine::parse_pkginfo;
use crate::runtime::archive::{
    ArchiveLimits, Expanded, TarFormat, TarMember, TarReader, validate_apk_tar, visit_tar,
};

const MAX_METADATA: u64 = 128 * 1024;
const MAX_CONTROL: u64 = MAX_METADATA * 4;
const MAX_CONTROL_RECORDS: u32 = 64;
const MAX_SIGNATURE: u64 = 8 * 1024;
const MAX_DATA_TAR: u64 = 8 * 1024 * 1024 * 1024;
const MAX_DATA_RECORDS: u32 = 250_000;
const TICK_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub(crate) struct PkgInfo {
    pub pkgname: String,
    pub pkgver: String,
    pub arch: String,
    pub origin: String,
    pub size: u64,
    pub hdrmd5: [u8; 16],
    pub signed: bool,
    control_start: u64,
    data_start: u64,
    data_end: u64,
}

impl PkgInfo {
    pub(in crate::runtime) fn matches_arch(&self, target: &str) -> bool {
        self.arch == "noarch" || self.arch == target
    }
}

pub(in crate::runtime) fn inspect_with_progress(
    file: &mut File,
    max_bytes: u64,
    progress: impl FnMut() -> Result<()>,
) -> Result<PkgInfo> {
    inspect_file(file, max_bytes, &[], |_, _| Ok(()), progress)
}

pub(in crate::runtime) fn inspect_protecting(
    file: &mut File,
    max_bytes: u64,
    protected: &[&str],
    visit: impl FnMut(&Path, bool) -> Result<()>,
) -> Result<PkgInfo> {
    inspect_file(file, max_bytes, protected, visit, || Ok(()))
}

fn inspect_file(
    file: &mut File,
    max_bytes: u64,
    protected: &[&str],
    visit: impl FnMut(&Path, bool) -> Result<()>,
    progress: impl FnMut() -> Result<()>,
) -> Result<PkgInfo> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "APK must be a regular file");
    ensure!(
        metadata.len() <= max_bytes,
        "APK exceeds compressed size limit"
    );
    file.seek(SeekFrom::Start(0))?;
    let result = inspect_stream(
        file.take(metadata.len().saturating_add(1)),
        ArchiveLimits {
            bytes: MAX_DATA_TAR,
            files: MAX_DATA_RECORDS,
        },
        protected,
        visit,
        progress,
    )?;
    ensure!(
        result.data_end == metadata.len(),
        "APK length changed during inspection"
    );
    Ok(result)
}

fn inspect_stream(
    input: impl Read,
    mut limits: ArchiveLimits,
    protected: &[&str],
    mut visit: impl FnMut(&Path, bool) -> Result<()>,
    progress: impl FnMut() -> Result<()>,
) -> Result<PkgInfo> {
    inspect_members(
        input,
        SegmentQuota::unrestricted(),
        progress,
        |data, tick, _| {
            let data = Limited {
                reader: data,
                remaining: limits.bytes,
                until_tick: TICK_BYTES,
                tick: Some(tick),
            };
            validate_apk_tar(data, &mut limits, protected, |path, directory| {
                visit(path, directory).map_err(io::Error::other)
            })?;
            Ok(())
        },
    )
}

pub(crate) fn visit_apk(
    input: impl Read,
    expanded: u64,
    mut limits: ArchiveLimits,
    visit: impl FnMut(&[u8], u64, u32, &mut dyn Read) -> Result<()>,
) -> Result<PkgInfo> {
    inspect_members(
        input,
        SegmentQuota {
            expanded,
            records: limits.files,
        },
        || Ok(()),
        |data, _, records| {
            limits.files = records;
            visit_tar(data, TarFormat::ApkData, &mut limits, visit)
        },
    )
}

struct SegmentQuota {
    expanded: u64,
    records: u32,
}

impl SegmentQuota {
    fn unrestricted() -> Self {
        Self {
            expanded: u64::MAX,
            records: u32::MAX,
        }
    }
}

fn inspect_members(
    input: impl Read,
    mut quota: SegmentQuota,
    mut progress: impl FnMut() -> Result<()>,
    read_data: impl FnOnce(&mut dyn Read, &dyn Fn() -> io::Result<()>, u32) -> Result<()>,
) -> Result<PkgInfo> {
    progress()?;
    let progress = std::cell::RefCell::new(progress);
    let tick = || progress.borrow_mut()().map_err(io::Error::other);
    let mut input = MemberInput {
        reader: BufReader::new(input),
        position: 0,
        digest: None,
        next_tick: TICK_BYTES,
        tick: &tick,
    };
    ensure!(
        !input.fill_buf()?.starts_with(b"ADB"),
        "APK v3 is unsupported"
    );

    let (signed, control_start, control) =
        match read_segment(&mut input, true, b".PKGINFO", &mut quota)? {
            Segment::Signature => {
                let offset = input.position;
                (
                    true,
                    offset,
                    read_control(&mut input, b".PKGINFO", &mut quota)?,
                )
            }
            Segment::Control(control) => (false, 0, control),
        };
    let raw = control.context("missing .PKGINFO in APK control segment")?;
    let info = parse_pkginfo(std::str::from_utf8(&raw).context(".PKGINFO is not UTF-8")?)?;
    let data_start = input.position;
    input.digest = Some(Sha256::new());
    read_data(
        &mut Expanded {
            input: GzDecoder::new(&mut input),
            remaining: &mut quota.expanded,
        },
        &tick,
        quota.records,
    )
    .context("invalid APK data segment")?;
    let digest = input
        .digest
        .take()
        .context("missing APK data digest")?
        .finalize();
    ensure!(
        input.fill_buf()?.is_empty(),
        "trailing bytes or gzip members after APK data"
    );
    ensure!(digest[..] == info.datahash, "APK datahash mismatch");
    Ok(PkgInfo {
        pkgname: info.pkgname.into(),
        pkgver: info.pkgver.into(),
        arch: info.arch.into(),
        origin: info.origin.into(),
        size: info.size,
        hdrmd5: Md5::digest(&raw).into(),
        signed,
        control_start,
        data_start,
        data_end: input.position,
    })
}

/// Reopens just the data member of the same immutable file passed to `inspect`.
/// The caller must read to EOF to verify the gzip footer and the decoded quota.
pub(in crate::runtime) fn data_tar<'a>(
    file: &'a mut File,
    info: &PkgInfo,
    max_unpacked_bytes: u64,
) -> Result<impl Read + 'a> {
    file.seek(SeekFrom::Start(info.data_start))?;
    Ok(Limited {
        reader: GzDecoder::new(BufReader::new(file.take(info.data_end - info.data_start))),
        remaining: max_unpacked_bytes.min(MAX_DATA_TAR),
        until_tick: TICK_BYTES,
        tick: None,
    })
}

/// Reads the optional legacy bootstrap script from the previously validated file.
pub(in crate::runtime) fn post_install(file: &mut File, info: &PkgInfo) -> Result<Option<Vec<u8>>> {
    file.seek(SeekFrom::Start(info.control_start))?;
    let reader = BufReader::new(file.take(info.data_start - info.control_start));
    read_control(reader, b".post-install", &mut SegmentQuota::unrestricted())
}

enum Segment {
    Signature,
    Control(Option<Vec<u8>>),
}

fn read_control(
    input: impl BufRead,
    wanted: &[u8],
    quota: &mut SegmentQuota,
) -> Result<Option<Vec<u8>>> {
    match read_segment(input, false, wanted, quota)? {
        Segment::Signature => unreachable!("read_segment rejects signatures here"),
        Segment::Control(content) => Ok(content),
    }
}

fn read_segment(
    input: impl BufRead,
    allow_signature: bool,
    wanted: &[u8],
    quota: &mut SegmentQuota,
) -> Result<Segment> {
    let mut tar = TarReader::new(
        Expanded {
            input: GzDecoder::new(input),
            remaining: &mut quota.expanded,
        },
        TarFormat::ApkSegment,
    );
    let records = quota.records.min(MAX_CONTROL_RECORDS);
    let mut limit = ArchiveLimits {
        bytes: MAX_CONTROL,
        files: records,
    };
    let first = tar.next(&mut limit)?.context("empty APK tar segment")?;
    let first_name = first.path.as_os_str().as_bytes();
    if first_name.starts_with(b".SIGN.") {
        ensure!(allow_signature, "unexpected APK signature segment");
        ensure!(
            [
                b".SIGN.RSA.".as_slice(),
                b".SIGN.RSA256.",
                b".SIGN.RSA512.",
                b".SIGN.DSA."
            ]
            .iter()
            .any(|prefix| first_name
                .strip_prefix(*prefix)
                .is_some_and(|suffix| !suffix.is_empty()))
                && first.path.components().count() == 1
                && first.kind.is_file()
                && (1..=MAX_SIGNATURE).contains(&first.size),
            "invalid APK signature record"
        );
        tar.skip(first.size)?;
        ensure!(
            tar.next(&mut limit)?.is_none(),
            "extra APK signature segment record"
        );
        quota.records -= records - limit.files;
        return Ok(Segment::Signature);
    }

    let mut seen = 0u8;
    let mut content = None;
    let mut member = Some(first);
    while let Some(TarMember {
        path, kind, size, ..
    }) = member
    {
        let name = path.as_os_str().as_bytes();
        let flag = 1
            << match name {
                b".PKGINFO" => 0,
                b".pre-install" => 1,
                b".post-install" => 2,
                b".pre-upgrade" => 3,
                b".post-upgrade" => 4,
                b".pre-deinstall" => 5,
                b".post-deinstall" => 6,
                b".trigger" => 7,
                _ => anyhow::bail!("unknown APK control record"),
            };
        ensure!(
            kind.is_file() && size <= MAX_METADATA,
            "invalid APK control record"
        );
        ensure!(seen & flag == 0, "duplicate APK control record");
        seen |= flag;
        if name == wanted {
            let mut bytes = vec![0; usize::try_from(size)?];
            tar.input.read_exact(&mut bytes)?;
            content = Some(bytes);
        } else {
            tar.skip(size)?;
        }
        member = tar.next(&mut limit)?;
    }
    quota.records -= records - limit.files;
    Ok(Segment::Control(content))
}

/// Retains the unread bytes across gzip members and only hashes bytes the
/// single-member decoder actually consumes (not bytes read ahead from disk).
struct MemberInput<'a, R> {
    reader: BufReader<R>,
    position: u64,
    digest: Option<Sha256>,
    next_tick: u64,
    tick: &'a dyn Fn() -> io::Result<()>,
}

impl<R: Read> BufRead for MemberInput<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.position >= self.next_tick {
            (self.tick)()?;
            self.next_tick = self.position.saturating_add(TICK_BYTES);
        }
        self.reader.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        if let Some(digest) = &mut self.digest {
            digest.update(&self.reader.buffer()[..amount]);
        }
        self.position += amount as u64;
        self.reader.consume(amount);
    }
}

impl<R: Read> Read for MemberInput<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(output)?;
        self.consume(n);
        Ok(n)
    }
}

struct Limited<'a, R> {
    reader: R,
    remaining: u64,
    until_tick: u64,
    tick: Option<&'a dyn Fn() -> io::Result<()>>,
}

impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let limit = self.remaining.saturating_add(1).min(output.len() as u64) as usize;
        let n = self.reader.read(&mut output[..limit])?;
        self.remaining = self.remaining.checked_sub(n as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "APK expanded data limit exceeded",
            )
        })?;
        if let Some(tick) = self.tick {
            if n as u64 >= self.until_tick {
                tick()?;
                self.until_tick = TICK_BYTES;
            } else {
                self.until_tick -= n as u64;
            }
        }
        Ok(n)
    }
}

pub(in crate::runtime) fn fuzz_archive(
    bytes: &[u8],
    root: &File,
    limits: ArchiveLimits,
) -> Result<()> {
    let info = inspect_stream(bytes, limits, &[], |_, _| Ok(()), || Ok(()))?;
    let data = &bytes[usize::try_from(info.data_start)?..];
    crate::runtime::archive::extract_tar(GzDecoder::new(data), root, limits)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    use flate2::{Compression, write::GzEncoder};
    use tar::{EntryType, Header};

    const LIMITS: ArchiveLimits = ArchiveLimits {
        bytes: 64 * 1024,
        files: 64,
    };
    const SCRIPT: &[u8] = b"#!/bin/sh\nexit 0\n";

    fn gzip(input: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(input).unwrap();
        encoder.finish().unwrap()
    }

    fn entry(tar: &mut Vec<u8>, kind: EntryType, path: &[u8], target: &[u8], data: &[u8]) {
        let mut header = Header::new_ustar();
        header.as_old_mut().name[..path.len()].copy_from_slice(path);
        header.as_old_mut().linkname[..target.len()].copy_from_slice(target);
        header.set_entry_type(kind);
        header.set_mode(0o755);
        header.set_size(data.len() as u64);
        header.set_cksum();
        tar.extend(header.as_bytes());
        tar.extend(data);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }

    fn payload() -> Vec<u8> {
        let mut data = Vec::new();
        entry(&mut data, EntryType::Directory, b"usr/", b"", b"");
        entry(
            &mut data,
            EntryType::Regular,
            b"usr/payload",
            b"",
            b"hello\n",
        );
        entry(
            &mut data,
            EntryType::Link,
            b"usr/hardlink",
            b"usr/payload",
            b"",
        );
        entry(
            &mut data,
            EntryType::Symlink,
            b"usr/symlink",
            b"payload",
            b"",
        );
        data.resize(data.len() + 1024, 0);
        data
    }

    fn apk(data: &[u8], signed: bool, expected_hash: Option<[u8; 32]>) -> (Vec<u8>, String) {
        let mut package = if signed {
            let mut tar = Vec::new();
            entry(
                &mut tar,
                EntryType::XHeader,
                b"PaxHeaders/sign",
                b"",
                b"11 mtime=0\n",
            );
            entry(
                &mut tar,
                EntryType::Regular,
                b".SIGN.RSA.key.rsa.pub",
                b"",
                b"signature",
            );
            gzip(&tar)
        } else {
            Vec::new()
        };
        let info = format!(
            "pkgname = busybox-binsh\npkgver = 1.37.0-r14\narch = noarch\norigin = busybox\n\
             size = 8192\ndepend = busybox\ndepend = /foo\ndatahash = {}\n",
            hex::encode(expected_hash.unwrap_or_else(|| Sha256::digest(data).into()))
        );
        let mut control = Vec::new();
        entry(
            &mut control,
            EntryType::XHeader,
            b"PaxHeaders/info",
            b"",
            b"11 mtime=0\n",
        );
        entry(
            &mut control,
            EntryType::Regular,
            b".PKGINFO",
            b"",
            info.as_bytes(),
        );
        entry(
            &mut control,
            EntryType::Regular,
            b".post-install",
            b"",
            SCRIPT,
        );
        package.extend(gzip(&control));
        package.extend(data);
        (package, info)
    }

    fn inspect_bytes(bytes: &[u8]) -> Result<PkgInfo> {
        inspect_stream(bytes, LIMITS, &[], |_, _| Ok(()), || Ok(()))
    }

    #[test]
    fn decodes_pax_cut_segments_and_reopens_only_validated_members() {
        let unpacked = payload();
        let data = gzip(&unpacked);
        for signed in [false, true] {
            let (bytes, metadata) = apk(&data, signed, None);
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(&bytes).unwrap(); // Inspect must rewind.
            let info = inspect_with_progress(&mut file, bytes.len() as u64, || Ok(())).unwrap();
            assert_eq!(info.signed, signed);
            assert_eq!(info.pkgname, "busybox-binsh");
            assert_eq!(info.origin, "busybox");
            assert_eq!(info.size, 8192);
            assert!(info.matches_arch("x86_64"));
            assert_eq!(
                info.hdrmd5,
                <[u8; 16]>::from(Md5::digest(metadata.as_bytes()))
            );
            assert_eq!(
                post_install(&mut file, &info).unwrap().as_deref(),
                Some(SCRIPT)
            );

            let mut output = Vec::new();
            data_tar(&mut file, &info, unpacked.len() as u64)
                .unwrap()
                .read_to_end(&mut output)
                .unwrap();
            assert_eq!(unpacked, output);
            assert!(
                data_tar(&mut file, &info, unpacked.len() as u64 - 1)
                    .unwrap()
                    .read_to_end(&mut Vec::new())
                    .is_err()
            );
            assert!(inspect_with_progress(&mut file, bytes.len() as u64 - 1, || Ok(())).is_err());
        }
    }

    #[test]
    fn rejects_wrong_data_hash_extra_members_truncation_and_v3() {
        let data = gzip(&payload());
        let (mut bytes, _) = apk(&data, true, Some([0; 32]));
        assert!(
            inspect_bytes(&bytes)
                .unwrap_err()
                .to_string()
                .contains("datahash mismatch")
        );
        (bytes, _) = apk(&data, true, None);
        assert!(inspect_bytes(&bytes[..bytes.len() - 1]).is_err());
        bytes.extend(gzip(&[]));
        assert!(
            inspect_bytes(&bytes)
                .unwrap_err()
                .to_string()
                .contains("trailing bytes")
        );
        assert!(
            inspect_bytes(b"ADB.test")
                .unwrap_err()
                .to_string()
                .contains("APK v3")
        );
        let mut invalid_footer = data;
        let crc_byte = invalid_footer.len() - 8;
        invalid_footer[crc_byte] ^= 1;
        assert!(inspect_bytes(&apk(&invalid_footer, true, None).0).is_err());
    }

    #[test]
    fn rejects_unsafe_paths_links_and_disagreeing_pax_sizes_with_valid_data_hashes() {
        for (kind, path, target) in [
            (
                EntryType::Regular,
                b"../../outside".as_slice(),
                b"".as_slice(),
            ),
            (EntryType::Regular, b"/outside", b""),
            (EntryType::Symlink, b"usr/outside", b"../../outside"),
            (EntryType::Link, b"usr/other", b"usr/missing"),
        ] {
            let mut tar = Vec::new();
            entry(&mut tar, kind, path, target, b"");
            tar.resize(tar.len() + 1024, 0);
            assert!(inspect_bytes(&apk(&gzip(&tar), true, None).0).is_err());
        }
        let mut tar = Vec::new();
        entry(
            &mut tar,
            EntryType::XHeader,
            b"PaxHeaders/file",
            b"",
            b"9 size=1\n",
        );
        entry(&mut tar, EntryType::Regular, b"file", b"", b"");
        tar.resize(tar.len() + 1024, 0);
        let error = inspect_bytes(&apk(&gzip(&tar), true, None).0).unwrap_err();
        assert!(format!("{error:#}").contains("PAX size"));
    }

    #[test]
    fn protects_runtime_paths_without_rejecting_alias_leaves() {
        fn make_data(extra: Option<&[u8]>) -> Vec<u8> {
            let mut tar = Vec::new();
            entry(&mut tar, EntryType::Directory, b"run/", b"", b"");
            entry(&mut tar, EntryType::Symlink, b"var/run", b"../run", b"");
            if let Some(path) = extra {
                entry(&mut tar, EntryType::Regular, path, b"", b"write");
            }
            tar.resize(tar.len() + 1024, 0);
            apk(&gzip(&tar), true, None).0
        }
        let mut found = Vec::new();
        inspect_stream(
            &*make_data(None),
            LIMITS,
            &["run"],
            |path, directory| {
                found.push((path.to_path_buf(), directory));
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            found,
            [
                (Path::new("run").into(), true),
                (Path::new("var/run").into(), false)
            ]
        );
        for path in [b"run/blocked".as_slice(), b"var/run/blocked"] {
            assert!(
                inspect_stream(
                    &*make_data(Some(path)),
                    LIMITS,
                    &["run"],
                    |_, _| Ok(()),
                    || Ok(())
                )
                .is_err()
            );
        }
    }

    #[test]
    fn cancels_during_a_single_large_decoded_member() {
        let mut tar = Vec::new();
        entry(
            &mut tar,
            EntryType::Regular,
            b"payload",
            b"",
            &vec![0; TICK_BYTES as usize],
        );
        tar.resize(tar.len() + 1024, 0);
        let (bytes, _) = apk(&gzip(&tar), true, None);
        let mut calls = 0;
        let error = inspect_stream(
            &*bytes,
            ArchiveLimits {
                bytes: 2 * TICK_BYTES,
                ..LIMITS
            },
            &[],
            |_, _| Ok(()),
            || {
                calls += 1;
                ensure!(calls == 1, "cancelled");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("cancelled"));
    }
}
