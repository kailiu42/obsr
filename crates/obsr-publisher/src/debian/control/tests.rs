use std::io::{Cursor, Write};

use flate2::write::GzEncoder;
use flate2::{Compression, Crc};
use lzma_rust2::{XzOptions, XzWriter};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tar::{Builder, EntryType, Header};

use super::*;

const CONTROL: &[u8] = b"Package: obsr-demo\nVersion: 2:1.0-1\nArchitecture: all\n\
    Depends: libc6 (>= 2.34),\n libgcc-s1\nMulti-Arch: foreign\n\
    Description: summary\n longer description\n .\n second paragraph\n";
const DATA: [u8; 1024] = [0; 1024];

fn append_tar(
    builder: &mut Builder<Vec<u8>>,
    kind: EntryType,
    name: &[u8],
    bytes: &[u8],
) -> Result<()> {
    let mut header = Header::new_gnu();
    // Set the raw name so invalid paths exercise the reader rather than the builder.
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_entry_type(kind);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    builder.append(&header, bytes)?;
    Ok(())
}

fn control_tar(control: &[u8]) -> Result<Vec<u8>> {
    let mut builder = Builder::new(Vec::new());
    append_tar(&mut builder, EntryType::Directory, b"./", b"")?;
    append_tar(&mut builder, EntryType::Regular, b"./control", control)?;
    Ok(builder.into_inner()?)
}

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut package = AR_MAGIC.to_vec();
    for (name, bytes) in members {
        let size = bytes.len();
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            0, 0, 0, "100644"
        );
        assert_eq!(header.len(), AR_HEADER_BYTES);
        package.extend_from_slice(header.as_bytes());
        package.extend_from_slice(bytes);
        if size % 2 != 0 {
            package.push(b'\n');
        }
    }
    package
}

fn unpack(package: &[u8]) -> Result<Fields> {
    read_package(Cursor::new(package), package.len() as u64)
}

fn unpack_member(name: &str, control: &[u8]) -> Result<Fields> {
    unpack(&ar(&[
        ("debian-binary", b"2.0\n"),
        (name, control),
        ("data.tar", &DATA),
    ]))
}

fn gzip(bytes: &[u8], zero_padding: usize) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes)?;
    let zeros = [0; 8192];
    let mut padding = zero_padding;
    while padding != 0 {
        let chunk = padding.min(zeros.len());
        encoder.write_all(&zeros[..chunk])?;
        padding -= chunk;
    }
    Ok(encoder.finish()?)
}

#[test]
fn control_codecs_preserve_debian_fields_and_reject_truncated_streams() -> Result<()> {
    let tar = control_tar(CONTROL)?;
    let gzip = gzip(&tar, 0)?;
    let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(0))?;
    xz.write_all(&tar)?;
    let xz = xz.finish()?;
    let zstd = compress_to_vec(tar.as_slice(), CompressionLevel::Fastest);

    for (name, bytes) in [
        ("control.tar", tar),
        ("control.tar.gz", gzip),
        ("control.tar.xz", xz),
        ("control.tar.zst", zstd),
    ] {
        let fields = unpack_member(name, &bytes)?;
        assert_eq!(fields["Version"], "2:1.0-1");
        assert_eq!(fields["Depends"], "libc6 (>= 2.34),\n libgcc-s1");
        assert_eq!(
            fields["Description"],
            "summary\n longer description\n .\n second paragraph"
        );
        assert_eq!(fields["Multi-Arch"], "foreign");
        assert!(
            unpack_member(name, &bytes[..bytes.len() - 1]).is_err(),
            "truncated {name}"
        );
    }
    Ok(())
}

#[test]
fn zstd_checks_all_frames_even_after_the_tar_terminator() -> Result<()> {
    let tar = control_tar(CONTROL)?;
    let mut zstd = compress_to_vec(tar.as_slice(), CompressionLevel::Fastest);
    // Empty single-segment frame carrying the low 32 bits of XXH64("").
    zstd.extend_from_slice(&[
        0x28, 0xb5, 0x2f, 0xfd, 0x24, 0, 1, 0, 0, 0x99, 0xe9, 0xd8, 0x51,
    ]);
    assert_eq!(
        unpack_member("control.tar.zst", &zstd)?["Package"],
        "obsr-demo"
    );
    if let Some(last) = zstd.last_mut() {
        *last ^= 1;
    }
    let error = unpack_member("control.tar.zst", &zstd).expect_err("invalid trailing checksum");
    assert!(format!("{error:#}").contains("incorrect Zstd frame checksum"));
    Ok(())
}

#[test]
fn refuses_excessive_windows_and_dictionaries_before_decoding() {
    // Non-single-segment Zstd frame requesting a 128 MiB window.
    let zstd = [0x28, 0xb5, 0x2f, 0xfd, 0, 0x88];
    let error = unpack_member("control.tar.zst", &zstd).expect_err("oversized Zstd window");
    assert!(format!("{error:#}").contains("window_size is too big"));

    // XZ stream header (CRC64), followed by a block header specifying a 128 MiB LZMA2 dictionary.
    let mut xz = vec![
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 4, 0xe6, 0xd6, 0xb4, 0x46,
    ];
    let block_header = [2, 0, 0x21, 1, 30, 0, 0, 0];
    let mut crc = Crc::new();
    crc.update(&block_header);
    xz.extend_from_slice(&block_header);
    xz.extend_from_slice(&crc.sum().to_le_bytes());
    let error = unpack_member("control.tar.xz", &xz).expect_err("oversized XZ dictionary");
    assert!(format!("{error:#}").contains("needed memory too big"));
}

#[test]
fn validates_ar_order_required_members_sizes_and_padding() -> Result<()> {
    let tar = control_tar(CONTROL)?;
    let version = ("debian-binary/", b"2.1\nfuture line\n".as_slice());
    let control = ("control.tar/", tar.as_slice());
    let data = ("data.tar/", DATA.as_slice());
    assert_eq!(
        unpack(&ar(&[
            version,
            ("_optional/", b"x"),
            control,
            data,
            ("_trailing/", b"x")
        ]))?["Package"],
        "obsr-demo"
    );
    for members in [
        vec![control, version, data],
        vec![version, data, control],
        vec![version, control],
        vec![version, control, control, data],
        vec![version, control, data, control],
        vec![("debian-binary", b"3.0\n"), control, data],
    ] {
        assert!(
            unpack(&ar(&members)).is_err(),
            "unexpected ar members: {:?}",
            members.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
    }

    let mut truncated = ar(&[version, control, data]);
    truncated.pop();
    assert!(unpack(&truncated).is_err());
    let mut invalid_padding = ar(&[version, control, data, ("_sign", b"x")]);
    *invalid_padding
        .last_mut()
        .expect("odd-sized member has padding") = b'!';
    assert!(unpack(&invalid_padding).is_err());
    Ok(())
}

#[test]
fn refuses_unsafe_shadowed_and_non_file_control_entries() -> Result<()> {
    for (name, kind) in [
        (b"/postinst".as_slice(), EntryType::Regular),
        (b"../postinst", EntryType::Regular),
        (b"./subdir/../control", EntryType::Regular),
        (b"control", EntryType::Symlink),
        (b"./control", EntryType::Directory),
        (b"././control", EntryType::Regular),
    ] {
        let mut builder = Builder::new(Vec::new());
        append_tar(&mut builder, EntryType::Regular, b"control", CONTROL)?;
        append_tar(&mut builder, kind, name, b"")?;
        assert!(
            unpack_member("control.tar", &builder.into_inner()?).is_err(),
            "tar member {name:?} ({kind:?})"
        );
    }

    let mut builder = Builder::new(Vec::new());
    append_tar(&mut builder, EntryType::Regular, b"control", CONTROL)?;
    append_tar(
        &mut builder,
        EntryType::GNULongName,
        b"././@LongLink",
        b"../postinst\0",
    )?;
    append_tar(&mut builder, EntryType::Regular, b"safe-looking", b"")?;
    assert!(unpack_member("control.tar", &builder.into_inner()?).is_err());
    Ok(())
}

#[test]
fn reads_a_gnu_long_path_without_treating_its_placeholder_as_control() -> Result<()> {
    let mut builder = Builder::new(Vec::new());
    let mut long_name = vec![b'x'; 150];
    long_name.push(0);
    append_tar(
        &mut builder,
        EntryType::GNULongName,
        b"././@LongLink",
        &long_name,
    )?;
    append_tar(
        &mut builder,
        EntryType::Regular,
        b"control",
        b"not a control paragraph",
    )?;
    append_tar(&mut builder, EntryType::Regular, b"./control", CONTROL)?;
    assert_eq!(
        unpack_member("control.tar", &builder.into_inner()?)?["Package"],
        "obsr-demo"
    );
    Ok(())
}

#[test]
fn control_is_exactly_one_deb822_paragraph() -> Result<()> {
    for appended in [
        b"pAcKaGe: shadow\n".as_slice(),
        b"\nPackage: injected\nVersion: 1\nArchitecture: amd64\n",
    ] {
        let mut control = CONTROL.to_vec();
        control.extend_from_slice(appended);
        assert!(unpack_member("control.tar", &control_tar(&control)?).is_err());
    }
    Ok(())
}

#[test]
fn control_archive_limits_include_padding_and_non_control_members() -> Result<()> {
    let tar = control_tar(CONTROL)?;
    let padding = MAX_TAR_BYTES as usize - tar.len();
    assert_eq!(
        unpack_member("control.tar.gz", &gzip(&tar, padding)?)?["Package"],
        "obsr-demo"
    );
    assert!(unpack_member("control.tar.gz", &gzip(&tar, padding + 512)?).is_err());

    let mut builder = Builder::new(Vec::new());
    append_tar(&mut builder, EntryType::Regular, b"control", CONTROL)?;
    for i in 1..MAX_MEMBERS {
        append_tar(
            &mut builder,
            EntryType::Regular,
            format!("extra{i}").as_bytes(),
            b"",
        )?;
    }
    let mut tar = builder.into_inner()?;
    assert_eq!(unpack_member("control.tar", &tar)?["Package"], "obsr-demo");
    // Add one header just before the terminator, without adding any decompressed payload.
    let terminator = tar.len() - DATA.len();
    tar.copy_within(1024..1536, terminator);
    tar.extend_from_slice(&[0; 512]);
    let error = unpack_member("control.tar", &tar).expect_err("too many tar members");
    assert!(format!("{error:#}").contains("control tar exceeds 4096 members"));
    Ok(())
}

#[test]
fn control_file_limit_precedes_deb822_parsing() -> Result<()> {
    let mut text = CONTROL.to_vec();
    let mut index = 0;
    while text.len() < MAX_CONTROL_BYTES as usize {
        text.extend_from_slice(format!("X-Extra-{index}: ").as_bytes());
        text.resize(
            (text.len() + 128 * 1024).min(MAX_CONTROL_BYTES as usize - 1),
            b'x',
        );
        text.push(b'\n');
        index += 1;
    }
    assert_eq!(
        unpack_member("control.tar", &control_tar(&text)?)?["Package"],
        "obsr-demo"
    );
    text.push(b'\n');
    let error =
        unpack_member("control.tar", &control_tar(&text)?).expect_err("oversized control file");
    assert!(format!("{error:#}").contains("control file exceeds 1 MiB"));
    Ok(())
}
