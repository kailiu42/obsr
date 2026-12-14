//! Final build files and a small newc codec for HTTP archive fixtures.

use std::io::Write as _;

use bytes::Bytes;

pub const PUBLIC_FILES: &[(&str, &[u8])] = &[
    ("app_1-1_amd64.deb", b"deb\x00payload"),
    ("app-debug-tools_1-1_amd64.deb", b"ordinary package"),
    ("app-1-1-x86_64.pkg.tar.gz", b"gzip\x1f"),
    ("app-1-1-x86_64.pkg.tar.xz", b"xz\xfd"),
    ("app-1-1-x86_64.pkg.tar.zst", b"zstd\x28"),
    ("app-1-1-x86_64.pkg.tar.zst.sig", b"signature\xff"),
    ("demo.orig-1-1-x86_64.pkg.tar.zst", b"Arch package"),
    ("demo.orig-1-1-x86_64.pkg.tar.zst.sig", b"Arch signature"),
    ("app-1-r0.apk", b"apk signed"),
    ("app-1-1.x86_64.rpm", b"rpm\xed"),
    ("provenance.json", b"{\"signed\":true}"),
];

pub const DEBIAN_SOURCE: (&str, &[u8]) = ("app_1-1.dsc", b"debian source metadata");

pub const SOURCE_FILES: &[(&str, &[u8])] = &[
    ("app_1-1_amd64.changes", b"debian changes"),
    ("app_1-1_amd64.buildinfo", b"debian buildinfo"),
    ("app_1.orig.tar.xz", b"upstream source"),
    ("demo_1.orig-docs.tar.xz", b"Debian source component"),
    ("app_1-1.debian.tar.zst", b"debian delta"),
    ("app-1-1.src.rpm", b"rpm source"),
    ("app-1-1.nosrc.rpm", b"rpm source without upstream"),
    ("app-debuginfo-1-1.x86_64.rpm", b"rpm debug info"),
    ("app-debugsource-1-1.x86_64.rpm", b"rpm debug sources"),
];

const HEADER_LEN: usize = 110;
const TRAILER: &str = "TRAILER!!!";

/// Encode small static fixture members in their given order.
pub fn newc(files: &[(&str, &[u8])]) -> Bytes {
    let mut bytes = Vec::new();
    for &(name, data) in files.iter().chain(&[(TRAILER, &[][..])]) {
        let size = data.len();
        let namesize = name.len() + 1;
        write!(
            bytes,
            "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{namesize:08x}00000000{name}\0"
        )
        .expect("write newc entry");
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    Bytes::from(bytes)
}

/// Decode member names and bytes, including `.errors`, from a complete small archive.
pub fn newc_members(mut bytes: &[u8]) -> Vec<(&str, &[u8])> {
    let mut members = Vec::new();
    loop {
        let (header, rest) = bytes.split_at_checked(HEADER_LEN).expect("newc header");
        assert_eq!(&header[..6], b"070701", "newc magic");
        let hex = |field| {
            usize::from_str_radix(std::str::from_utf8(field).expect("ASCII hex"), 16)
                .expect("newc hex field")
        };
        let size = hex(&header[54..62]);
        let namesize = hex(&header[94..102]);
        let name = rest[..namesize]
            .strip_suffix(b"\0")
            .expect("NUL-terminated newc name");
        let name = std::str::from_utf8(name).expect("UTF-8 newc name");
        let data_offset = (HEADER_LEN + namesize).next_multiple_of(4) - HEADER_LEN;
        let data = &rest[data_offset..][..size];
        bytes = &rest[data_offset + size.next_multiple_of(4)..];
        if name == TRAILER {
            assert!(data.is_empty() && bytes.is_empty(), "newc trailer");
            return members;
        }
        members.push((name, data));
    }
}
