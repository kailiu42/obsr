// SPDX-License-Identifier: GPL-2.0-or-later

use std::io::{BufReader, Cursor, Write as _};

use flate2::{Compression, write::GzEncoder};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sha2::{Digest as _, Sha256};
use tar::{EntryType, Header};

use super::super::{INITRD, KERNEL, extract_tar_package};
use super::*;

const FORMATS: [RecipeFormat; 3] = [
    RecipeFormat::Debian,
    RecipeFormat::Arch,
    RecipeFormat::Alpine,
];
const KERNEL_NAME: &[u8] = b".build.kernel.kvm";
const INITRD_NAME: &[u8] = b".build.initrd.kvm";
const MODE: u32 = 0o640;
const LIMIT: u64 = 1024 * 1024;

fn gzip(input: &[u8]) -> Vec<u8> {
    let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
    writer.write_all(input).unwrap();
    writer.finish().unwrap()
}

fn zstd(input: &[u8]) -> Vec<u8> {
    compress_to_vec(input, CompressionLevel::Fastest)
}

fn header(archive: &mut Vec<u8>, name: &[u8], kind: EntryType, link: &[u8], size: u64) {
    let mut header = Header::new_ustar();
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.as_old_mut().linkname[..link.len()].copy_from_slice(link);
    header.set_entry_type(kind);
    header.set_mode(MODE);
    header.set_size(size);
    header.set_cksum();
    archive.extend(header.as_bytes());
}

fn entry(archive: &mut Vec<u8>, name: &[u8], kind: EntryType, link: &[u8], data: &[u8]) {
    header(archive, name, kind, link, data.len() as u64);
    archive.extend(data);
    archive.resize(archive.len().next_multiple_of(512), 0);
}

fn end(archive: &mut Vec<u8>) {
    archive.resize(archive.len() + 1024, 0);
}

fn ar(archive: &mut Vec<u8>, name: &str, contents: &[u8]) {
    archive.extend(
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            "100644",
            contents.len(),
        )
        .bytes(),
    );
    archive.extend(contents);
    if !contents.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
}

fn deb(payload: &[u8], control: &[u8]) -> (Vec<u8>, u64) {
    let mut metadata = Vec::new();
    entry(&mut metadata, b"./", EntryType::Directory, b"", b"");
    entry(
        &mut metadata,
        b"./control",
        EntryType::Regular,
        b"",
        control,
    );
    end(&mut metadata);
    let mut archive = b"!<arch>\n".to_vec();
    ar(&mut archive, "debian-binary", b"2.0\n");
    ar(&mut archive, "_optional", b"x");
    ar(&mut archive, "control.tar.gz", &gzip(&metadata));
    ar(&mut archive, "data.tar.gz", &gzip(payload));
    (archive, (metadata.len() + payload.len()) as u64)
}

fn arch(payload: &[u8]) -> (Vec<u8>, u64) {
    let mut metadata = Vec::new();
    entry(
        &mut metadata,
        b".PKGINFO",
        EntryType::Regular,
        b"",
        b"pkgname = kernel-obs-build\npkgver = 2:1.3-7.1\narch = x86_64\n",
    );
    metadata.extend(payload);
    (zstd(&metadata), metadata.len() as u64)
}

fn apk(payload: &[u8], signed: bool, valid_hash: bool) -> (Vec<u8>, u64) {
    let mut signature = Vec::new();
    if signed {
        entry(
            &mut signature,
            b".SIGN.RSA.key.rsa.pub",
            EntryType::Regular,
            b"",
            b"signature",
        );
    }
    let data = gzip(payload);
    let digest = if valid_hash {
        Sha256::digest(&data).into()
    } else {
        [0; 32]
    };
    let mut metadata = Vec::new();
    let contents = format!(
        "pkgname = kernel-obs-build\npkgver = 1.3-r7\narch = x86_64\norigin = linux-lts\n\
         size = 1024\ndatahash = {}\n",
        hex::encode(digest),
    );
    entry(
        &mut metadata,
        b".PKGINFO",
        EntryType::Regular,
        b"",
        contents.as_bytes(),
    );
    // APK v2's signature and control gzip members omit the tar end marker.
    let mut archive = if signed { gzip(&signature) } else { Vec::new() };
    archive.extend(gzip(&metadata));
    archive.extend(data);
    (
        archive,
        (signature.len() + metadata.len() + payload.len()) as u64,
    )
}

fn fixture(format: RecipeFormat, mut payload: Vec<u8>) -> (Vec<u8>, u64, Nevra) {
    end(&mut payload);
    let (archive, expanded) = match format {
        RecipeFormat::Debian => deb(
            &payload,
            b"Package: kernel-obs-build\nVersion: 2:1.3-rc1-7+deb12u1\nArchitecture: amd64\n",
        ),
        RecipeFormat::Arch => arch(&payload),
        RecipeFormat::Alpine => apk(&payload, true, true),
        _ => panic!("not a tar package format"),
    };
    let (epoch, version, release, arch) = match format {
        RecipeFormat::Debian => (Some("2"), "1.3-rc1", "7+deb12u1", "amd64"),
        RecipeFormat::Arch => (Some("2"), "1.3", "7.1", "x86_64"),
        RecipeFormat::Alpine => (None, "1.3", "r7", "x86_64"),
        _ => panic!("not a tar package format"),
    };
    let pin = Nevra {
        name: "kernel-obs-build".into(),
        epoch: epoch.map(str::to_owned),
        version: Some(version.into()),
        release: Some(release.into()),
        arch: Some(arch.into()),
    };
    (archive, expanded, pin)
}

fn read_package(format: RecipeFormat, archive: &[u8], limit: u64, pin: &Nevra) -> Result<()> {
    visit(
        format,
        BufReader::with_capacity(3, archive),
        archive.len() as u64,
        limit,
        pin,
        |_, _, _, _| Ok(()),
    )
}

fn boot_pair(
    format: RecipeFormat,
    archive: &[u8],
    limit: u64,
    pin: &Nevra,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (mut kernel, mut initrd) = (Vec::new(), Vec::new());
    extract_tar_package(
        format,
        Cursor::new(archive),
        archive.len() as u64,
        limit,
        pin,
        &mut kernel,
        &mut initrd,
    )?;
    Ok((kernel, initrd))
}

#[test]
fn boot_pairs_in_all_native_layouts() {
    for format in FORMATS {
        let mut payload = Vec::new();
        entry(&mut payload, b".", EntryType::Directory, b"", b"");
        entry(
            &mut payload,
            b"./.build.kernel.kvm",
            EntryType::Regular,
            b"",
            b"kernel",
        );
        entry(
            &mut payload,
            INITRD_NAME,
            EntryType::Regular,
            b"",
            b"initrd",
        );
        let (archive, expanded, pin) = fixture(format, payload);
        assert_eq!(
            boot_pair(format, &archive, expanded, &pin).unwrap(),
            (b"kernel".to_vec(), b"initrd".to_vec()),
            "{format:?}"
        );
        assert!(read_package(format, &archive, expanded - 1, &pin).is_err());
    }
}

#[test]
fn verifies_every_frozen_identity_component() {
    for format in FORMATS {
        let (archive, _, pin) = fixture(format, Vec::new());
        read_package(format, &archive, LIMIT, &pin).unwrap();
        let mut wrong = pin.clone();
        for mutate in [
            (|p: &mut Nevra| p.name = "different".into()) as fn(&mut Nevra),
            |p| p.epoch = Some("1".into()),
            |p| p.version = None,
            |p| p.release = Some("different".into()),
            |p| p.arch = Some("different".into()),
        ] {
            wrong.clone_from(&pin);
            mutate(&mut wrong);
            assert!(read_package(format, &archive, LIMIT, &wrong).is_err());
        }
    }
}

#[test]
fn rejects_missing_links_duplicate_aliases_and_invalid_sizes_at_either_root_output() {
    for format in FORMATS {
        for (target, other) in [(KERNEL_NAME, INITRD_NAME), (INITRD_NAME, KERNEL_NAME)] {
            let mut payload = Vec::new();
            entry(&mut payload, other, EntryType::Regular, b"", b"other");
            let (archive, _, pin) = fixture(format, payload.clone());
            let error = boot_pair(format, &archive, LIMIT, &pin).unwrap_err();
            assert!(
                format!("{error:#}").contains("matching initrd"),
                "{error:#}"
            );

            let kind_and_data = [
                (EntryType::Symlink, other),
                (EntryType::Link, other),
                (EntryType::Regular, &b""[..]),
            ];
            for (kind, link) in kind_and_data {
                let mut bad = payload.clone();
                entry(&mut bad, target, kind, link, b"");
                let (archive, _, pin) = fixture(format, bad);
                let error = boot_pair(format, &archive, LIMIT, &pin).unwrap_err();
                assert!(format!("{error:#}").contains("non-regular"), "{error:#}");
            }

            let mut oversized = payload.clone();
            let cap = if target == KERNEL_NAME {
                KERNEL
            } else {
                INITRD
            };
            header(&mut oversized, target, EntryType::Regular, b"", cap + 1);
            let (archive, _, pin) = fixture(format, oversized);
            let error = boot_pair(format, &archive, u64::MAX, &pin).unwrap_err();
            assert!(
                format!("{error:#}").contains("oversized project boot member"),
                "{error:#}"
            );

            entry(&mut payload, target, EntryType::Regular, b"", b"target");
            let alias = [b"./".as_slice(), target].concat();
            entry(&mut payload, &alias, EntryType::Regular, b"", b"duplicate");
            let (archive, _, pin) = fixture(format, payload);
            let error = boot_pair(format, &archive, LIMIT, &pin).unwrap_err();
            assert!(format!("{error:#}").contains("duplicate"), "{error:#}");
        }
    }
}

#[test]
fn visits_canonical_paths_with_modes_and_reader_boundaries() {
    for format in FORMATS {
        let mut payload = Vec::new();
        entry(&mut payload, b"./dir/", EntryType::Directory, b"", b"");
        entry(
            &mut payload,
            b"./dir/member",
            EntryType::Regular,
            b"",
            b"hello",
        );
        entry(&mut payload, b"dir/next", EntryType::Regular, b"", b"world");
        let (archive, _, pin) = fixture(format, payload);
        let mut members = Vec::new();
        visit(
            format,
            BufReader::with_capacity(3, archive.as_slice()),
            archive.len() as u64,
            LIMIT,
            &pin,
            |name, size, mode, data| {
                if name == b".PKGINFO" {
                    return Ok(());
                }
                let mut contents = Vec::new();
                if name == b"dir/member" {
                    // The next callback is independent even if this one stops early.
                    data.take(1).read_to_end(&mut contents)?;
                } else {
                    data.read_to_end(&mut contents)?;
                }
                members.push((name.to_vec(), size, mode, contents));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            members,
            [
                (b"dir".to_vec(), 0, libc::S_IFDIR | MODE, Vec::new()),
                (
                    b"dir/member".to_vec(),
                    5,
                    libc::S_IFREG | MODE,
                    b"h".to_vec(),
                ),
                (
                    b"dir/next".to_vec(),
                    5,
                    libc::S_IFREG | MODE,
                    b"world".to_vec()
                ),
            ],
            "{format:?}",
        );
    }
}

#[test]
fn rejects_unsafe_paths_and_incomplete_compressed_packages() {
    for format in FORMATS {
        for name in [
            b"/absolute".as_slice(),
            b"dir/../escape",
            b"dir//alias",
            b".",
        ] {
            let mut payload = Vec::new();
            entry(&mut payload, name, EntryType::Regular, b"", b"x");
            let (archive, _, pin) = fixture(format, payload);
            assert!(read_package(format, &archive, LIMIT, &pin).is_err());
        }
        let (mut archive, _, pin) = fixture(format, Vec::new());
        assert!(
            visit(
                format,
                archive.as_slice(),
                archive.len() as u64 + 1,
                LIMIT,
                &pin,
                |_, _, _, _| Ok(()),
            )
            .is_err()
        );
        archive.truncate(archive.len() - 2);
        assert!(read_package(format, &archive, LIMIT, &pin).is_err());
    }
}

#[test]
fn rejects_overlong_effective_pax_paths_and_counts_apk_metadata_records() {
    // The wire path is short; the effective PAX path exceeds PATH_MAX while
    // keeping individual components well below the per-component limit.
    let mut path = b"dir/".repeat(1024);
    path.push(b'x');
    let size = path.len() + b"0000 path=\n".len();
    let mut pax = format!("{size} path=").into_bytes();
    pax.extend(path);
    pax.push(b'\n');
    let mut payload = Vec::new();
    entry(
        &mut payload,
        b"PaxHeaders/path",
        EntryType::XHeader,
        b"",
        &pax,
    );
    entry(&mut payload, b"short", EntryType::Regular, b"", b"");
    for format in FORMATS {
        let (archive, _, pin) = fixture(format, payload.clone());
        let error = read_package(format, &archive, LIMIT, &pin).unwrap_err();
        assert!(
            format!("{error:#}").contains("invalid archive path"),
            "{error:#}"
        );
    }

    let mut payload = Vec::new();
    entry(&mut payload, b"member", EntryType::Regular, b"", b"");
    let (archive, _, _) = fixture(RecipeFormat::Alpine, payload);
    for records in [2, 3] {
        let result = visit_apk(
            archive.as_slice(),
            LIMIT,
            ArchiveLimits {
                bytes: LIMIT,
                files: records,
            },
            |_, _, _, _| Ok(()),
        );
        assert_eq!(result.is_ok(), records == 3, "{result:?}");
    }
}

#[test]
fn rejects_multiple_arch_declarations_and_debian_control_identities() {
    let mut payload = Vec::new();
    entry(
        &mut payload,
        b"./.PKGINFO",
        EntryType::Regular,
        b"",
        b"pkgname = kernel-obs-build\npkgver = 2:1.3-7.1\narch = x86_64\n",
    );
    let (archive, _, pin) = fixture(RecipeFormat::Arch, payload);
    assert!(read_package(RecipeFormat::Arch, &archive, LIMIT, &pin).is_err());

    let (_, _, pin) = fixture(RecipeFormat::Debian, Vec::new());
    let (archive, _) = deb(
        &[0; 1024],
        b"Package: other\nPackage: kernel-obs-build\nVersion: 2:1.3-rc1-7+deb12u1\n\
          Architecture: amd64\n",
    );
    assert!(read_package(RecipeFormat::Debian, &archive, LIMIT, &pin).is_err());
}

#[test]
fn apk_accepts_native_unsigned_layout_but_rejects_datahash_mismatch_and_trailing_member() {
    let format = RecipeFormat::Alpine;
    let (_, _, pin) = fixture(format, Vec::new());
    let mut payload = Vec::new();
    end(&mut payload);
    let (mut unsigned, _) = apk(&payload, false, true);
    read_package(format, &unsigned, LIMIT, &pin).unwrap();
    unsigned.extend(gzip(&[]));
    assert!(read_package(format, &unsigned, LIMIT, &pin).is_err());
    let (bad_hash, _) = apk(&payload, true, false);
    let error = read_package(format, &bad_hash, LIMIT, &pin).unwrap_err();
    assert!(
        format!("{error:#}").contains("datahash mismatch"),
        "{error:#}"
    );
}
