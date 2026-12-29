mod support;

use obsr_model::xml::{self, buildinfo::BuildInfo};
use support::assert_contract;

#[test]
fn upstream_build_info() {
    for input in [
        include_str!("data/upstream/samples/buildinfo.xml"),
        include_str!("data/upstream/samples/buildinfo-finished-job.xml"),
    ] {
        assert_contract::<BuildInfo>(input, None);
    }
}

#[test]
fn full_build_info_wire_layout() {
    assert_contract::<BuildInfo>(include_str!("data/obsr/buildinfo-all-fields.xml"), None);
}

#[test]
fn build_info_check_uses_bool01_and_omits_the_legacy_default() {
    let legacy = "<buildinfo>\n  <debuginfo>1</debuginfo>\n</buildinfo>\n";
    let parsed = xml::from_str::<BuildInfo>(legacy).expect("legacy build info");
    assert_eq!(parsed.check, None);
    assert_eq!(xml::to_string(&parsed).unwrap(), legacy);

    for (literal, value) in [("0", false), ("1", true)] {
        let input = format!("<buildinfo>\n  <check>{literal}</check>\n</buildinfo>\n");
        let parsed = xml::from_str::<BuildInfo>(&input).expect("build info with check");
        assert_eq!(parsed.check, Some(value));
        assert_eq!(xml::to_string(&parsed).unwrap(), input);
    }
    for literal in ["", "2", "true", "false"] {
        let input = format!("<buildinfo><check>{literal}</check></buildinfo>");
        assert!(xml::from_str::<BuildInfo>(&input).is_err(), "{literal:?}");
    }
}

#[test]
fn mixed_build_info_preserves_each_header_checksum() {
    let input = include_str!("data/obsr/buildinfo-mixed-hdrmd5.xml");
    assert_contract::<BuildInfo>(input, None);

    let mut info = xml::from_str_strict::<BuildInfo>(input).expect("decode mixed buildinfo");
    let dependencies: Vec<_> = info
        .build_dependencies
        .iter()
        .map(|dep| {
            (
                dep.name.as_deref(),
                dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
            )
        })
        .collect();
    assert_eq!(
        dependencies,
        [
            (
                Some("example-lib"),
                Some("0123456789abcdef0123456789abcdef")
            ),
            (Some("container:extra"), None),
            (Some("example-extra"), None),
            (
                Some("container:base"),
                Some("fedcba9876543210fedcba9876543210")
            ),
        ]
    );

    let image = info.preinstallimage.as_mut().expect("preinstall image");
    assert_eq!(image.hdrmd5, None);
    image.hdrmd5 = Some(
        "00112233445566778899aabbccddeeff"
            .parse()
            .expect("valid image header checksum"),
    );

    let encoded = xml::to_string(&info).expect("encode buildinfo with image checksum");
    let decoded = xml::from_str_strict::<BuildInfo>(&encoded).expect("read encoded buildinfo");
    assert_eq!(decoded.preinstallimage, info.preinstallimage);
    assert_eq!(decoded.build_dependencies, info.build_dependencies);
}
