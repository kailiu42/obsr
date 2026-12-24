use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{export_members, openssl, verify_archive};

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
