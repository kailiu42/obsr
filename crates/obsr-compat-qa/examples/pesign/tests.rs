use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{export_members, openssl, targets, verify_archive};

const REQUEST: &str = "kernel-default.cpio.rsasign";
const SIGNATURE: &str = "kernel-default.cpio.rsasign.sig";

struct Entry<'a> {
    name: &'a str,
    data: &'a [u8],
    mode: u32,
    links: u32,
}

fn regular<'a>(name: &'a str, data: &'a [u8]) -> Entry<'a> {
    Entry {
        name,
        data,
        mode: 0o100644,
        links: 1,
    }
}

fn append(bytes: &mut Vec<u8>, entry: &Entry<'_>, metadata: u32) {
    write!(
        bytes,
        "070701{metadata:08x}{:08x}{metadata:08x}{metadata:08x}{:08x}{metadata:08x}\
         {:08x}00000000000000000000000000000000{:08x}00000000",
        entry.mode,
        entry.links,
        entry.data.len(),
        entry.name.len() + 1
    )
    .unwrap();
    bytes.extend_from_slice(entry.name.as_bytes());
    bytes.resize((bytes.len() + 1).next_multiple_of(4), 0);
    bytes.extend_from_slice(entry.data);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

fn newc(entries: &[Entry<'_>], metadata: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        append(&mut bytes, entry, metadata + index as u32);
    }
    append(
        &mut bytes,
        &Entry {
            mode: 0,
            ..regular("TRAILER!!!", b"")
        },
        0,
    );
    bytes
}

fn make_identity(work: &Path, name: &str) -> (PathBuf, PathBuf) {
    let key = work.join(format!("{name}.key"));
    let cert = work.join(format!("{name}.crt"));
    openssl(
        Command::new("openssl")
            .args(["req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc"])
            .args(["-days", "1", "-subj"])
            .arg(format!("/CN={name}"))
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert),
    )
    .unwrap();
    (cert, key)
}

fn sign(work: &Path, key: &Path, data: &[u8]) -> Vec<u8> {
    let payload = work.join("payload");
    fs::write(&payload, data).unwrap();
    openssl(
        Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(key)
            .arg(payload),
    )
    .unwrap()
}

#[test]
fn verifies_raw_signatures_and_compares_reference_without_newc_metadata() {
    let work = tempfile::tempdir().unwrap();
    let request = work.path().join(REQUEST);
    let signature = work.path().join(SIGNATURE);
    let reference_dir = work.path().join("reference");
    fs::create_dir(&reference_dir).unwrap();
    let reference = reference_dir.join(SIGNATURE);
    let (cert, key) = make_identity(work.path(), "project");
    let (wrong_cert, _) = make_identity(work.path(), "wrong-project");
    let files = [
        regular("./lib/modules/kernel.ko", b"abc"),
        regular("boot/vmlinuz", b"def"),
        regular("misc/file", b"ghi"),
    ];
    let mod_sig = sign(work.path(), &key, files[0].data);
    let boot_sig = sign(work.path(), &key, files[1].data);
    let misc_sig = sign(work.path(), &key, files[2].data);
    let signatures = [
        regular("lib/modules/kernel.ko.sig", &mod_sig),
        regular("boot/vmlinuz.sig", &boot_sig),
        regular("misc/file.sig", &misc_sig),
    ];
    fs::write(&request, newc(&files, 10)).unwrap();
    fs::write(&signature, newc(&signatures, 20)).unwrap();
    let mut padded = newc(
        &[
            Entry {
                mode: 0o100600,
                ..regular("./lib/modules/kernel.ko.sig", &mod_sig)
            },
            regular("boot/vmlinuz.sig", &boot_sig),
            regular("misc/file.sig", &misc_sig),
        ],
        30,
    );
    padded.resize(padded.len().next_multiple_of(512), 0);
    fs::write(&reference, padded).unwrap();

    let mut out = Vec::new();
    let summary = verify_archive(&cert, &request, &signature, Some(&reference), &mut out).unwrap();
    let manifest = String::from_utf8(out).unwrap();
    assert!(manifest.starts_with(concat!(
        "lib/modules/kernel.ko\tmodule\t3\t",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
        "boot/vmlinuz\tpe-attributes\t3\t",
    )));
    assert!(manifest.contains("\nmisc/file\tother\t3\t"));
    assert_eq!(summary.counts, [1, 1, 1]);
    assert_eq!(summary.bytes, 9);

    let check = |cert: &Path, reference: Option<&Path>, reason: &str| {
        let error = verify_archive(cert, &request, &signature, reference, &mut Vec::new())
            .err()
            .expect("archive should fail verification");
        assert!(format!("{error:#}").contains(reason), "{error:#}");
    };
    check(&wrong_cert, None, "lib/modules/kernel.ko: invalid RSA");

    let mut broken = mod_sig.clone();
    broken[0] ^= 1;
    let broken_signature = regular(signatures[0].name, &broken);
    fs::write(&reference, newc(&[broken_signature], 0)).unwrap();
    check(
        &cert,
        Some(&reference),
        "raw signature differs from reference",
    );
    fs::write(&signature, newc(&[regular(signatures[0].name, &broken)], 0)).unwrap();
    check(&cert, None, "lib/modules/kernel.ko: invalid RSA");

    fs::write(&signature, newc(&signatures, 0)).unwrap();
    fs::write(&request, newc(&[regular(files[0].name, b"abd")], 0)).unwrap();
    check(&cert, None, "lib/modules/kernel.ko: invalid RSA");

    fs::write(&request, newc(&files, 0)).unwrap();
    fs::write(
        &signature,
        newc(&[regular(signatures[1].name, &boot_sig)], 0),
    )
    .unwrap();
    check(
        &cert,
        None,
        "expected lib/modules/kernel.ko.sig, found boot/vmlinuz.sig",
    );

    fs::write(&signature, newc(&signatures[..1], 0)).unwrap();
    check(&cert, None, "missing signature for boot/vmlinuz");

    fs::write(&request, newc(&files[..1], 0)).unwrap();
    fs::write(&signature, newc(&signatures, 0)).unwrap();
    check(&cert, None, "extra signature member");
    check(
        &cert,
        Some(&work.path().join("bad.sig")),
        "signature basename",
    );
    check(
        &cert,
        Some(&signature),
        "signature and reference must be separate files",
    );
}

#[test]
fn exports_relative_regular_files_in_order_into_a_fresh_private_tree() {
    let work = tempfile::tempdir().unwrap();
    let request = work.path().join(REQUEST);
    let directory = work.path().join("members");
    fs::write(
        &request,
        newc(
            &[regular("./z/sub/mod.ko", b"module"), regular("a", b"other")],
            0,
        ),
    )
    .unwrap();
    let mut out = Vec::new();
    export_members(&request, &directory, &mut out).unwrap();
    assert_eq!(out, b"z/sub/mod.ko\na\n");
    assert_eq!(fs::read(directory.join("z/sub/mod.ko")).unwrap(), b"module");
    assert_eq!(fs::read(directory.join("a")).unwrap(), b"other");
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o077,
        0
    );
    assert!(export_members(&request, &directory, &mut Vec::new()).is_err());
    assert_eq!(fs::read(directory.join("a")).unwrap(), b"other");
}

#[test]
fn rejects_unsafe_members_without_leaving_an_export_tree() {
    let work = tempfile::tempdir().unwrap();
    let request = work.path().join(REQUEST);
    let directory = work.path().join("members");
    let reject = |input: Vec<u8>, expected: &str| {
        fs::write(&request, input).unwrap();
        let mut out = Vec::new();
        let error = export_members(&request, &directory, &mut out).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert!(out.is_empty());
        assert!(!directory.exists());
    };
    for name in [
        "../escape",
        "/escape",
        "a/../escape",
        "a//escape",
        "a\nescape",
    ] {
        reject(newc(&[regular(name, b"payload")], 0), "unsafe newc path");
    }
    reject(
        newc(
            &[Entry {
                mode: 0o120777,
                ..regular("symlink", b"../escape")
            }],
            0,
        ),
        "not a regular file",
    );
    reject(
        newc(
            &[Entry {
                links: 2,
                ..regular("hardlink", b"payload")
            }],
            0,
        ),
        "single-link regular file",
    );
    reject(
        newc(&[regular("path", b"one"), regular("./path", b"two")], 0),
        "duplicate newc path",
    );
    for paths in [["path", "path/child"], ["path/child", "path"]] {
        reject(
            newc(&[regular(paths[0], b"one"), regular(paths[1], b"two")], 0),
            "conflicts with a parent directory",
        );
    }
    let mut archive = newc(&[regular("path", b"payload")], 0);
    archive.push(b'!');
    reject(archive, "data after newc trailer");
    let mut archive = newc(&[regular("path", b"payload")], 0);
    archive.truncate(120); // 116 bytes of header + name; just four of seven payload bytes.
    reject(archive, "truncated newc member");
    let mut archive = newc(&[regular("path", b"payload")], 0);
    archive.pop();
    reject(archive, "truncated newc padding");
    assert!(!work.path().join("escape").exists());
}

fn signed_module(dir: &Path, cert: &Path, key: &Path, bytes: &[u8]) -> Vec<u8> {
    let unsigned = dir.join("unsigned");
    fs::write(&unsigned, bytes).unwrap();
    let cms = openssl(
        Command::new("openssl")
            .args(["cms", "-sign", "-binary", "-in"])
            .arg(&unsigned)
            .arg("-signer")
            .arg(cert)
            .arg("-inkey")
            .arg(key)
            .args(["-nocerts", "-noattr", "-md", "sha256", "-outform", "DER"]),
    )
    .unwrap();
    let mut signed = bytes.to_vec();
    signed.extend_from_slice(&cms);
    signed.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 0]);
    signed.extend_from_slice(&u32::try_from(cms.len()).unwrap().to_be_bytes());
    signed.extend_from_slice(b"~Module signature appended~\n");
    signed
}

fn zstd_compress(path: &Path) -> Vec<u8> {
    let output = Command::new("zstd")
        .args(["-q", "-1", "-c", "--"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "zstd: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn pe_verifier(dir: &Path, expected: &[u8]) -> PathBuf {
    fs::write(dir.join("expected-pe"), expected).unwrap();
    let executable = dir.join("verify-pe");
    fs::write(
        &executable,
        b"#!/bin/sh\n\
          base=${0%/*}\n\
          test \"$#\" -eq 3 && test \"$1\" = --cert && \
          test \"$2\" = \"$base/project.crt\" && \
          cmp -s -- \"$base/expected-pe\" \"$3\" && \
          : > \"$base/pe-verified\"\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    executable
}

fn cat_rpm(rpm: &Path) -> Command {
    let mut command = Command::new("cat");
    command.arg("--").arg(rpm);
    command
}

fn assert_target_error(result: anyhow::Result<()>, expected: &[&str]) {
    let error = result.expect_err("target verification should fail");
    let diagnostic = format!("{error:#}");
    for part in expected {
        assert!(diagnostic.contains(part), "expected {part:?}: {diagnostic}");
    }
}

#[test]
fn verifies_all_selected_members_with_one_producer_per_rpm() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let (cert, key) = make_identity(dir, "project");
    let first = signed_module(dir, &cert, &key, b"first module in the first RPM");
    let mut second = signed_module(dir, &cert, &key, b"second module in the first RPM");
    let shared = signed_module(dir, &cert, &key, b"same module path in the other RPM");
    let image = b"signed PE image bytes";
    let verifier = pe_verifier(dir, image);
    let first_rpm = dir.join("first.rpm");
    let other_rpm = dir.join("other.rpm");
    let write_first = |second: &[u8]| {
        let module = dir.join("module.ko");
        fs::write(&module, second).unwrap();
        let compressed = zstd_compress(&module);
        fs::write(
            &first_rpm,
            newc(
                &[
                    regular("boot/image.efi", image),
                    Entry {
                        mode: 0o040755,
                        links: 2,
                        ..regular("unrelated", b"")
                    },
                    regular("./lib/modules/second.ko.zst", &compressed),
                    Entry {
                        mode: 0o120777,
                        ..regular("unrelated/link", b"../boot/image.efi")
                    },
                    regular("lib/modules/shared.ko", &first),
                ],
                1,
            ),
        )
        .unwrap();
    };
    write_first(&second);
    fs::write(
        &other_rpm,
        newc(
            &[
                regular("./lib/modules/shared.ko", &shared),
                regular("boot/image.efi", b"not a target in this RPM"),
            ],
            10,
        ),
    )
    .unwrap();
    let rows = concat!(
        "module\tfirst.rpm\t/lib/modules/shared.ko\n",
        "module\tother.rpm\t/lib/modules/shared.ko\n",
        "module\tfirst.rpm\t/lib/modules/second.ko.zst\n",
        "pe\tfirst.rpm\t/boot/image.efi\n",
    );
    let mut producers = Vec::new();
    targets::verify(rows.as_bytes(), &cert, dir, verifier.as_os_str(), |rpm| {
        producers.push(rpm.to_path_buf());
        cat_rpm(rpm)
    })
    .unwrap();
    producers.sort_unstable();
    assert_eq!(producers, [first_rpm.clone(), other_rpm]);
    assert!(dir.join("pe-verified").is_file(), "PE verifier was not run");

    second[0] ^= 1;
    write_first(&second);
    assert_target_error(
        targets::verify(rows.as_bytes(), &cert, dir, verifier.as_os_str(), cat_rpm),
        &[
            "first.rpm",
            "verify /lib/modules/second.ko.zst",
            "CMS Verification failure",
        ],
    );
}

#[test]
fn rejects_incomplete_duplicate_and_nonregular_rpm_targets() {
    const ROW: &str = "pe\tfirst.rpm\t/boot/image.efi\n";
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let cert = dir.join("project.crt");
    let rpm = dir.join("first.rpm");
    let image = b"signed PE image bytes";
    let verifier = pe_verifier(dir, image);
    let selected = || regular("boot/image.efi", image);
    let valid = newc(&[selected()], 1);
    let verify =
        |rows: &str| targets::verify(rows.as_bytes(), &cert, dir, verifier.as_os_str(), cat_rpm);

    fs::write(&rpm, &valid).unwrap();
    assert_target_error(
        verify(&format!("{ROW}pe\tfirst.rpm\t/boot/missing.efi\n")),
        &["first.rpm", "missing payload member /boot/missing.efi"],
    );
    assert_target_error(
        verify(&format!("{ROW}{ROW}")),
        &["duplicate target: first.rpm:/boot/image.efi"],
    );
    assert_target_error(
        targets::verify(ROW.as_bytes(), &cert, dir, verifier.as_os_str(), |path| {
            let mut command = Command::new("sh");
            command
                .args(["-c", "cat -- \"$1\" && exit 37", "rpm2cpio-fixture"])
                .arg(path);
            command
        }),
        &["first.rpm", "exited with", "37"],
    );

    let reject_archive = |archive: &[u8], reason: &str| {
        fs::write(&rpm, archive).unwrap();
        assert_target_error(verify(ROW), &["first.rpm", reason]);
    };
    reject_archive(
        &newc(
            &[
                selected(),
                regular("unrelated", b"irrelevant"),
                regular("./boot/image.efi", image),
            ],
            1,
        ),
        "duplicate payload member /boot/image.efi",
    );
    reject_archive(&valid[..valid.len() - 1], "truncated newc padding");
    for member in [
        Entry {
            mode: 0o120777,
            ..regular("./boot/image.efi", b"other-image.efi")
        },
        Entry {
            links: 2,
            ..selected()
        },
    ] {
        reject_archive(
            &newc(&[member], 1),
            "/boot/image.efi: expected a nonempty single-link regular file",
        );
    }
}

#[test]
fn bounds_selected_rpm_member_extraction_and_decompression() {
    const LIMIT: u64 = 256 * 1024 * 1024;
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let cert = dir.join("project.crt");
    let verifier = dir.join("unused-pe-verifier");
    let rpm = dir.join("first.rpm");
    let verify =
        |rows: &str| targets::verify(rows.as_bytes(), &cert, dir, verifier.as_os_str(), cat_rpm);

    let mut raw = newc(&[regular("lib/modules/raw.ko", b"x")], 1);
    for (size, reason) in [
        (LIMIT + 1, "/lib/modules/raw.ko: member exceeds size limit"),
        (LIMIT, "truncated newc member"),
    ] {
        // Change the newc filesize field without constructing a large archive.
        raw[54..62].copy_from_slice(format!("{size:08x}").as_bytes());
        fs::write(&rpm, &raw).unwrap();
        assert_target_error(
            verify("module\tfirst.rpm\t/lib/modules/raw.ko\n"),
            &["first.rpm", reason],
        );
    }

    // A sparse zero-filled input makes a small archive that really expands past the cap.
    let oversized = dir.join("oversized.ko");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(LIMIT + 1)
        .unwrap();
    let compressed = zstd_compress(&oversized);
    fs::write(
        &rpm,
        newc(&[regular("lib/modules/large.ko.zst", &compressed)], 1),
    )
    .unwrap();
    assert_target_error(
        verify("module\tfirst.rpm\t/lib/modules/large.ko.zst\n"),
        &[
            "verify /lib/modules/large.ko.zst",
            "decompressed module exceeds size limit",
        ],
    );
}
