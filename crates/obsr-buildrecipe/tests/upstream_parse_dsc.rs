//! Port of obs-build `t/parse_dsc.t` (build profile restrictions).

use bstr::ByteSlice;
use obsr_buildrecipe::{prjconf::read_config, recipe::deb};

const DSC: &[u8] = b"Format: 3.0 (quilt)\n\
Source: testpkg\n\
Build-Depends: debhelper-compat (= 13), always-dep, test-dep <!nocheck>, stage1-dep <stage1>, cross-dep <cross !nocheck>\n";

fn parsedeps(profiles: Option<&str>) -> String {
    let config = match profiles {
        Some(profiles) => format!("Macros:\n%deb_build_profiles {profiles}\n:Macros\n"),
        None => String::new(),
    };
    let config = read_config(b"x86_64", config.as_bytes());
    let parsed = deb::parse(&config, DSC).expect("the dsc parses");
    parsed
        .deps
        .iter()
        .map(|dep| dep.to_str_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn no_build_profiles() {
    assert_eq!(
        parsedeps(None),
        "debhelper-compat = 13, always-dep, test-dep"
    );
}

#[test]
fn empty_build_profiles() {
    assert_eq!(
        parsedeps(Some("")),
        "debhelper-compat = 13, always-dep, test-dep"
    );
}

#[test]
fn nocheck_profile() {
    assert_eq!(
        parsedeps(Some("nocheck")),
        "debhelper-compat = 13, always-dep"
    );
}

#[test]
fn stage1_profile() {
    assert_eq!(
        parsedeps(Some("stage1")),
        "debhelper-compat = 13, always-dep, test-dep, stage1-dep"
    );
}

#[test]
fn cross_profile() {
    assert_eq!(
        parsedeps(Some("cross")),
        "debhelper-compat = 13, always-dep, test-dep, cross-dep"
    );
}

#[test]
fn cross_and_nocheck_profiles() {
    assert_eq!(
        parsedeps(Some("cross nocheck")),
        "debhelper-compat = 13, always-dep"
    );
}
