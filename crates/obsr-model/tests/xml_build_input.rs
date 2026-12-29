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
