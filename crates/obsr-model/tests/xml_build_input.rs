mod support;

use obsr_model::xml::buildinfo::BuildInfo;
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
