mod support;

use obsr_model::xml::buildinfo::BuildInfo;
use obsr_model::xml::constraints::Constraints;
use obsr_model::xml::{XmlError, from_str, from_str_strict};
use support::{Schema, assert_contract};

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
fn worker_constraints() {
    for input in [
        include_str!("data/upstream/samples/constraints.xml"),
        include_str!("data/obsr/constraints-interleaved.xml"),
    ] {
        assert_contract::<Constraints>(input, Some(Schema::Rng("constraints.rng")));
    }
}

#[test]
fn lenient_constraints_ignore_unknown_children_without_losing_later_rules() {
    let known = "<constraints><hostlabel exclude=\"false\">fast</hostlabel>\
        <hardware><jobs>4</jobs></hardware></constraints>";
    let extended = "<constraints><future><nested/></future>\
        <hostlabel exclude=\"false\">fast</hostlabel>\
        <hardware><future/><jobs>4</jobs></hardware></constraints>";
    let expected = from_str_strict::<Constraints>(known).expect("known requirements should parse");
    assert_eq!(
        from_str::<Constraints>(extended)
            .expect("lenient reads should ignore unknown requirements"),
        expected,
    );
    assert!(matches!(
        from_str_strict::<Constraints>(extended),
        Err(XmlError::Unsupported { .. })
    ));
}
