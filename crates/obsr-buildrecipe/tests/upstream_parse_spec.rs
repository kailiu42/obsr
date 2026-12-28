//! Test vectors adapted from obs-build `t/parse_spec.t`, tag 20261204,
//! commit a1d70618b41ab5bc2f31985ae20d9af106060745 (GPL-2.0-only OR GPL-3.0-only).

use bstr::BString;
use obsr_buildrecipe::{
    macros::IncludeResolver,
    prjconf::read_config,
    recipe::{RecipeContext, RecipeInfo},
    spec::{SpecOptions, SpecParser},
};

fn strings(values: &[&str]) -> Vec<BString> {
    values.iter().copied().map(BString::from).collect()
}

fn check(input: &[u8], set_expected: impl FnOnce(&mut RecipeInfo)) {
    check_with(
        input,
        &RecipeContext::default(),
        SpecOptions::obs_build(),
        set_expected,
    );
}

fn check_with(
    input: &[u8],
    context: &RecipeContext<'_>,
    options: SpecOptions,
    set_expected: impl FnOnce(&mut RecipeInfo),
) {
    let config = read_config(b"x86_64", b"");
    let result = SpecParser::new(&config)
        .parse(input, context, options)
        .expect("spec fixture should parse");
    let mut expected = RecipeInfo::default();
    set_expected(&mut expected);
    assert_eq!(result, expected);
}

struct Include {
    name: &'static [u8],
    content: &'static [u8],
}

impl IncludeResolver for Include {
    fn resolve(&self, name: &[u8]) -> Option<BString> {
        (name == self.name).then(|| self.content.into())
    }
}

#[test]
fn preamble() {
    check(
        br"
Name: foo
Version: 1.0
Release: 1
Epoch: 42
ExclusiveArch: x86_64
ExcludeArch: i586
",
        |expected| {
            expected.name = Some("foo".into());
            expected.epoch = Some("42".into());
            expected.version = Some("1.0".into());
            expected.release = Some("1".into());
            expected.exclarch = Some(strings(&["x86_64"]));
            expected.badarch = Some(strings(&["i586"]));
            expected.subpacks = strings(&["foo"]);
        },
    );
}

#[test]
fn simple_build_requires() {
    check(
        br"
BuildRequires: foo
BuildRequires: bar > 1,baz
",
        |expected| expected.deps = strings(&["foo", "bar > 1", "baz"]),
    );
}

#[test]
fn build_requires_with_colons_and_no_space() {
    // Local regression: the pinned obs-build drops the last BuildRequires line.
    let input = include_bytes!("../oracle/limits/spec/tag-first-colon/input.spec");
    for options in [SpecOptions::obs_build(), SpecOptions::obs_backend()] {
        check_with(input, &RecipeContext::default(), options, |expected| {
            expected.name = Some("perl-Locale-Codes".into());
            expected.subpacks = strings(&["perl-Locale-Codes"]);
            expected.deps = strings(&[
                "perl(Test::Harness)",
                "coreutils",
                "findutils",
                "perl-generators",
                "perl-interpreter",
                "perl(Test::Inter)",
                "perl(ExtUtils::MakeMaker) >= 6.76",
                "perl(Test::More)",
            ]);
        });
    }
}

#[test]
fn colon_in_spec_tag_values() {
    // Local regression: only the first colon is a separator; the preamble
    // and nonempty-value rules are unchanged.
    let input = b"BuildRequires:foo:bar\n\
                  BuildRequires:\tperl(Test::Inter)\n\
                  URL:https://example.org:8443/source\n\
                  URL:\n\
                  BuildRequires:\n\
                  %build\n\
                  BuildRequires:ignored:value\n";
    for options in [SpecOptions::obs_build(), SpecOptions::obs_backend()] {
        check_with(input, &RecipeContext::default(), options, |expected| {
            expected.deps = strings(&["foo:bar", "perl(Test::Inter)"]);
            expected.url = Some("https://example.org:8443/source".into());
            expected.diagnostics = strings(&[
                "warning: spec file parser line 7: ignoring BuildRequires used beyond the preamble",
            ]);
        });
    }
}

#[test]
fn rich_build_requires() {
    check(
        br"
BuildRequires: foo (bar > 1 || (baz)) xxx
",
        |expected| expected.deps = strings(&["foo", "(bar > 1 || (baz))", "xxx"]),
    );
}

#[test]
fn pre_requires() {
    check(
        br"
Requires(pre): foo
PreReq: bar
Requires(post): baz
Requires(xxx): xxx
",
        |expected| expected.prereqs = strings(&["foo", "bar", "baz"]),
    );
}

#[test]
fn if_statements() {
    check(
        br#"
%if 1
BuildRequires: foo1
%endif

%if 0
BuildRequires: foo2
%endif

%if 1
BuildRequires: foo3
%else
BuildRequires: foo4
%endif

%if 0
BuildRequires: foo5
%else
BuildRequires: foo6
%endif

BuildRequires: foo7

%if ""
BuildRequires: foo8
%endif

%if "0"
BuildRequires: foo9
%endif
"#,
        |expected| {
            expected.deps = strings(&["foo1", "foo3", "foo6", "foo7", "foo9"]);
            expected.config_dependent = true;
        },
    );
}

#[test]
fn nested_if_statements() {
    check(
        br"
%if 1
%if 1
BuildRequires: foo1
%endif

%if 0
BuildRequires: foo2
%endif
%endif

%if 0
%if 1
BuildRequires: foo3
%endif

%if 0
BuildRequires: foo4
%endif
%endif

%if 1
%if 1
BuildRequires: foo5
%endif

%if 0
BuildRequires: foo6
%endif

%else

%if 1
BuildRequires: foo7
%endif

%if 0
BuildRequires: foo8
%endif
%endif

%if 0
%if 1
BuildRequires: foo9
%endif

%if 0
BuildRequires: foo10
%endif

%else

%if 1
BuildRequires: foo11
%endif

%if 0
BuildRequires: foo12
%endif
%endif
",
        |expected| {
            expected.deps = strings(&["foo1", "foo5", "foo11"]);
            expected.config_dependent = true;
        },
    );
}

#[test]
fn ifarch_statements() {
    check(
        br"
%ifarch i586
BuildRequires: foo1
%endif

%ifarch x86_64
BuildRequires: foo2
%endif

%ifarch i586 x86_64
BuildRequires: foo3
%endif

%ifnarch i586
BuildRequires: foo1
%endif

%ifnarch x86_64
BuildRequires: foo2
%endif

%ifnarch i586 x86_64
BuildRequires: foo3
%endif
",
        |expected| {
            expected.deps = strings(&["foo2", "foo3", "foo1"]);
            expected.config_dependent = true;
        },
    );
}

#[test]
fn include_statement() {
    let includes = Include {
        name: b"spec2",
        content: br"
BuildRequires: bar
BuildRequires: baz%%%%
",
    };
    check_with(
        br"
BuildRequires: foo
%include spec2
",
        &RecipeContext {
            includes: Some(&includes),
            ..RecipeContext::default()
        },
        SpecOptions::obs_build(),
        |expected| expected.deps = strings(&["foo", "bar", "baz%%"]),
    );
}

#[test]
fn elif_statements() {
    check(
        br"
%if 0
BuildRequires: foo1_1
%elif 0
BuildRequires: foo2_1
%if 1
%elif 1
%else
%endif
%elif 0
BuildRequires: foo3_1
%else
BuildRequires: foo4_1
%endif

%if 1
BuildRequires: foo1_2
%if 1
%elif 1
%else
%endif
%elif 0
BuildRequires: foo2_2
%elif 0
BuildRequires: foo3_2
%else
BuildRequires: foo4_2
%endif

%if 0
BuildRequires: foo1_3
%elif 1
BuildRequires: foo2_3
%elif 0
BuildRequires: foo3_3
%if 1
%elif 1
%else
%endif
%else
BuildRequires: foo4_3
%endif

%if 1
BuildRequires: foo1_4
%if 1
%elif 1
%else
%endif
%elif 1
BuildRequires: foo2_4
%elif 0
BuildRequires: foo3_4
%else
BuildRequires: foo4_4
%endif

%if 0
BuildRequires: foo1_5
%elif 0
%if 1
%elif 1
%else
%endif
BuildRequires: foo2_5
%elif 1
BuildRequires: foo3_5
%else
BuildRequires: foo4_5
%endif

%if 1
BuildRequires: foo1_6
%elif 0
BuildRequires: foo2_6
%elif 1
BuildRequires: foo3_6
%else
BuildRequires: foo4_6
%endif

%if 0
BuildRequires: foo1_7
%if 1
%elif 1
%else
%endif
%elif 1
BuildRequires: foo2_7
%elif 1
BuildRequires: foo3_7
%if 1
%elif 1
%else
%endif
%else
BuildRequires: foo4_7
%endif

%if 1
BuildRequires: foo1_8
%elif 1
BuildRequires: foo2_8
%elif 1
BuildRequires: foo3_8
%else
BuildRequires: foo4_8
%endif
",
        |expected| {
            expected.deps = strings(&[
                "foo4_1", "foo1_2", "foo2_3", "foo1_4", "foo3_5", "foo1_6", "foo2_7", "foo1_8",
            ]);
            expected.config_dependent = true;
        },
    );
}

#[test]
fn multiline_define() {
    check(
        br"
%global foo \
BuildRequires: bar \
%nil
BuildRequires: baz
",
        |expected| expected.deps = strings(&["baz"]),
    );
}

fn multiline_condition(definitions: &[u8], deps: &[&str]) {
    let input = [
        definitions,
        br"
%{?foo:
BuildRequires: foo
%{?!bar:
BuildRequires: bar
}
BuildRequires: baz
}xxx
",
    ]
    .concat();
    check(&input, |expected| expected.deps = strings(deps));
}

#[test]
fn multiline_condition_1() {
    multiline_condition(b"", &[]);
}

#[test]
fn multiline_condition_2() {
    multiline_condition(b"%global bar 1\n", &[]);
}

#[test]
fn multiline_condition_3() {
    multiline_condition(b"%global foo 1\n", &["foo", "bar", "baz"]);
}

#[test]
fn multiline_condition_4() {
    multiline_condition(b"%global foo 1\n%global bar 1\n", &["foo", "baz"]);
}

#[test]
fn load_macro_file() {
    // Upstream also labels this distinct assertion "multiline condition 4".
    let includes = Include {
        name: b"xxx",
        content: b"%mac_foo mac_bar\n",
    };
    check_with(
        br"
%{load:xxx}
Name: %mac_foo
",
        &RecipeContext {
            includes: Some(&includes),
            ..RecipeContext::default()
        },
        SpecOptions::obs_build(),
        |expected| {
            expected.name = Some("mac_bar".into());
            expected.subpacks = strings(&["mac_bar"]);
        },
    );
}

#[test]
fn subpackage_summary_and_description() {
    check_with(
        br"
Name: main
Summary: main summary
%description
main description

%package -n subpackage
Summary: subpackage summary
%description -n subpackage
subpackage description
",
        &RecipeContext::default(),
        SpecOptions {
            with_description: true,
            ..SpecOptions::obs_build()
        },
        |expected| {
            expected.name = Some("main".into());
            expected.summary = Some("main summary".into());
            expected.description = Some("main description".into());
            expected.subpacks = strings(&["main", "subpackage"]);
        },
    );
}
