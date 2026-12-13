//! Test vectors adapted from obs-build `t/macros.t`, tag 20261204,
//! commit a1d70618b41ab5bc2f31985ae20d9af106060745 (GPL-2.0-only OR GPL-3.0-only).

use bstr::BString;
use obsr_buildrecipe::{
    macros::{IncludeResolver, MacroError, MacroTable},
    preprocess::{LineKind, Mode, PreprocessError, Preprocessor},
};

fn check(cases: &[(&str, &str)]) {
    for (input, expected) in cases {
        let mut table = MacroTable::default();
        let mut actual = Vec::new();
        for line in input.split('\n') {
            let value = table
                .expand_line(line.as_bytes())
                .unwrap_or_else(|error| panic!("{input}: {error}"));
            actual.extend_from_slice(&value);
        }
        assert_eq!(actual.as_slice(), expected.as_bytes(), "{input}");
    }
}

#[test]
fn upstream_macro_substitution() {
    check(&[
        ("%%", "%"),
        ("%{%}", "%{%}"),
        ("%not_defined", "%not_defined"),
        ("%{not_defined}", "%{not_defined}"),
        ("%{}", "%{}"),
        ("%{ test }", "%{ test }"),
        ("%define this that\n%{this}", "that"),
        ("%define this that\n%{?this}", "that"),
        ("%define this that\n%{?that}", ""),
        ("%define this that\n%{?!this}", ""),
        ("%define this that\n%{?!that}", ""),
        ("%define this that\n%{?this:foo}", "foo"),
        ("%define this that\n%{?that:foo}", ""),
        ("%define this that\n%{?!this:foo}", ""),
        ("%define this that\n%{?!that:foo}", "foo"),
        (
            "%define this that\n%define that_that foo\n%{expand:%%{%{this}_that}}",
            "foo",
        ),
        (
            "%define bar() \"Bar %#: %{?1} %{?2}\"\n%define foo() \"Foo %#: %{?1} %{?2}\" %bar a\n%foo 1 2",
            "\"Foo 2: 1 2\" \"Bar 1: a \"",
        ),
        (
            "%define foo hello\" + \"world\n%[\"%foo\"]",
            "hello\" + \"world",
        ),
        (
            "%define foo hello\n%define bar world\n%{foo:%{bar}}",
            "hello",
        ),
        (
            "%define foo hello\n%define bar world\n%{?foo:%{bar}}",
            "world",
        ),
        ("%[1 + %[2 * 3]]", "7"),
        ("%[0 && %does_not_exist]", "0"),
    ]);
}

#[test]
fn upstream_builtin_macros() {
    check(&[
        ("%{shrink: a  b c }", "a b c"),
        ("%{expr: 1 + 2}", "3"),
        ("%{dirname:foo/bar}", "foo"),
        ("%{basename:foo/bar}", "bar"),
        ("%{dirname:foo}", "foo"),
        ("%{basename:foo}", "foo"),
        ("%{dirname:foo/bar/}", "foo/bar"),
        ("%{basename:foo/bar/}", ""),
        ("%{dirname:/}", ""),
        ("%{basename:/}", ""),
        ("%{dirname}", ""),
        ("%{basename}", ""),
        ("%define foo bar\n%define baz foo\n%{expand:%%%baz}", "bar"),
        ("%{expand %%%%%%%%}", "%%"),
        ("%define foo bar\n%{defined:foo}/%{defined:oof}", "1/0"),
        (
            "%bcond normally_on 1\n%bcond_with normally_off\n%bcond both_features %[%{with normally_on} && %{with normally_off}]\n%{with normally_on}/%{with normally_off}/%{with both_features}",
            "1/0/0",
        ),
        (
            "%define _with_normally_on 1\n%define _with_normally_off 1\n%bcond normally_on 1\n%bcond_with normally_off\n%bcond both_features %[%{with normally_on} && %{with normally_off}]\n%{with normally_on}/%{with normally_off}/%{with both_features}",
            "1/1/1",
        ),
        (
            "%bcond_override_default normally_on 0\n%bcond_override_default normally_off 1\n%bcond normally_on 1\n%bcond_with normally_off\n%{with normally_on}/%{with normally_off}",
            "0/1",
        ),
    ]);
}

#[test]
fn macro_arguments_stay_literal_and_are_scoped() {
    check(&[
        (
            "%define options(f:) [%-f %?-f %-f* %{-f} %{-f*}]\n%options -f value",
            "[%-f %?-f %-f* -f value value]",
        ),
        (
            "%define inner() <%1>\n%define outer() <%1>%{inner x}<%1>\n%outer %%unknown",
            "<%unknown><x><%unknown>",
        ),
        (
            "%define p(f:) <%#>|<%*>|<%**>|<%{-f*}>\n%p -f value %{quote:a b} %{quote:}",
            "<2>|<a b >|<-f value a b >|<value>",
        ),
        (
            "%define old x\n%global eager %old\n%define lazy %old\n%define old y\n%eager %lazy",
            "x y",
        ),
        ("%[0 && %(echo not executed)]", "0"),
        ("%[1 ? 32 : %(echo not executed)]", "32"),
        ("%define digits 12abc\n%[%digits + 3]", "15"),
    ]);
}

#[test]
fn macro_expressions_share_the_lua_budget_across_invocations() {
    let mut table = MacroTable::default();
    for definition in [
        br#"%define bracket %[lua:string.len(lua:string.rep("x", 750000))]"#.as_slice(),
        br#"%define builtin %{expr:lua:string.len(lua:string.rep("x", 750000))}"#,
    ] {
        table.expand_line(definition).expect("define the macro");
    }
    for name in [b"%{bracket}".as_slice(), b"%{builtin}"] {
        assert_eq!(
            table.expand_line(name).expect("one call fits").as_slice(),
            b"750000"
        );
    }
    assert_eq!(
        table.expand_line(b"%{bracket}%{builtin}%{bracket}"),
        Err(MacroError::ResourceLimit)
    );
}

#[test]
fn rejects_shell_expansion_and_bounds_local_and_global_work() {
    let mut table = MacroTable::default();
    assert_eq!(
        table.expand_line(b"a %(echo not executed) b"),
        Err(MacroError::ShellExpansion)
    );
    table
        .expand_line(b"%define loop %{loop}")
        .expect("defines a recursive macro");
    assert_eq!(table.expand_line(b"%{loop}"), Err(MacroError::StepLimit));
    assert_eq!(
        table.expand_line(b"%{rep x 1000000000}"),
        Err(MacroError::ResourceLimit)
    );
    let mut deep = b"%{expand:".repeat(80);
    deep.extend(std::iter::repeat_n(b'}', 80));
    assert_eq!(table.expand_line(&deep), Err(MacroError::ResourceLimit));
}

#[test]
fn step_limit_discards_the_unmatched_dependency_prefix() {
    let mut input = b"BuildRequires: ".to_vec();
    input.extend_from_slice(&b"%{?absent}".repeat(1001));
    input.extend_from_slice(b"spurious-%{name}\n");
    let mut pp = Preprocessor::new(&input, MacroTable::default(), Mode::Spec);
    assert_eq!(
        pp.next().expect("expanded dependency").kind,
        LineKind::Active(BString::from("BuildRequires: MACRO"))
    );
    assert_eq!(pp.diagnostics()[0].error, MacroError::StepLimit.into());
}

#[test]
fn config_macro_blocks_are_atomic_verbatim_and_conditional() {
    let input = b"%if 0\nMacros:\n%endif\n%(never evaluated)\n:Macros\n%else\n  MaCRoS:\n%endif\n%global x y\n\xff\n :MaCRoS \n%endif\nX: %{x}\n";
    let mut pp = Preprocessor::new(input, MacroTable::default(), Mode::Config);
    let lines: Vec<_> = pp.by_ref().map(|line| line.kind).collect();
    assert_eq!(
        lines,
        [
            LineKind::UnexpandedConditional("%if 0".into()),
            LineKind::Skipped,
            LineKind::Conditional,
            LineKind::Active(BString::from(b"macros:\n%endif\n%global x y\n\xff\n")),
            LineKind::Conditional,
            LineKind::Active(BString::from(b"X: %{x}")),
        ]
    );
    assert!(pp.diagnostics().is_empty());
}

#[test]
fn preprocessing_conditions_nested_and_elif() {
    let table = MacroTable::from_definitions(&[
        BString::from(b"%define _target_cpu aarch64"),
        BString::from(b"%define _target_os linux"),
        BString::from(b"%define myarch aarch64"),
    ]);
    let input = b"%ifarch x86_64\n%if %(would-fail)\nBad\n%endif\n%elifarch %myarch\nGood\n%elif 1\nBad\n%elif %(would-fail)\nBad\n%else\nBad\n%endif\n%ifnos linux\nBad\n%elifos linux\nGood again\n%endif\n";
    let mut pp = Preprocessor::new(input, table, Mode::Config);
    let active: Vec<_> = pp
        .by_ref()
        .filter_map(|line| match line.kind {
            LineKind::Active(expanded) => Some(expanded),
            _ => None,
        })
        .collect();
    assert_eq!(
        active,
        [BString::from(b"Good"), BString::from(b"Good again")]
    );
    assert!(pp.diagnostics().is_empty());
}

#[test]
fn preprocesses_continuations_without_rescanning_generated_percent() {
    let input = b"%define lines first\\\n%{?x:second %%x}\n%define x yes\n%{?x:\n%lines\n}\n";
    let pp = Preprocessor::new(input, MacroTable::default(), Mode::Spec);
    let active: Vec<_> = pp
        .filter_map(|line| match line.kind {
            LineKind::Active(value) if !value.is_empty() => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(
        active,
        [BString::from(b"first"), BString::from(b"second %x")]
    );
}

#[test]
fn multiline_macro_waits_only_for_backslash_before_a_joined_newline() {
    let cases = [
        (
            b"%if 0\n%{?foo:\nBuildRequires: a} \\\n%endif\nName: x\n".as_slice(),
            true,
        ),
        (
            b"%if 0\n%{?foo:\nBuildRequires: a \\\n  b}\n%endif\nName: x\n",
            false,
        ),
    ];
    for (input, name_is_active) in cases {
        let mut pp = Preprocessor::new(input, MacroTable::default(), Mode::Config);
        let found_name = pp
            .by_ref()
            .any(|line| matches!(line.kind, LineKind::Active(value) if value == b"Name: x"));
        assert_eq!(found_name, name_is_active, "{input:?}");
        if !name_is_active {
            assert_eq!(
                pp.diagnostics().last().map(|diagnostic| &diagnostic.error),
                Some(&PreprocessError::UnterminatedConditional)
            );
        }
    }
}

#[test]
fn config_diagnostics_keep_source_and_unterminated_inactive_condition() {
    let input = b"#!!line fragment:40\n%if 0\n%(must not run)\n";
    let mut pp = Preprocessor::new(input, MacroTable::default(), Mode::Config);
    pp.by_ref().for_each(drop);
    let [diagnostic] = pp.diagnostics() else {
        panic!("expected only EOF error")
    };
    assert_eq!(diagnostic.line, 42);
    assert_eq!(
        diagnostic.to_string(),
        "line fragment:42: unterminated if/ifarch/ifos statement"
    );
    assert_eq!(diagnostic.error, PreprocessError::UnterminatedConditional);
    let bad = Preprocessor::new(
        b"keep %(ignored) suffix\n",
        MacroTable::default(),
        Mode::Spec,
    )
    .next()
    .expect("the malformed line still emits the upstream marker");
    assert_eq!(bad.kind, LineKind::Active(BString::from(b"keep MACRO")));
}

#[test]
fn spec_includes_and_macro_loads_use_only_the_provided_resolver() {
    struct Includes;
    impl IncludeResolver for Includes {
        fn resolve(&self, name: &[u8]) -> Option<BString> {
            match name {
                b"macros" => Some(BString::from(b"%value from-loader\n")),
                b"lines" => Some(BString::from(b"X: %{value}\n")),
                _ => None,
            }
        }
    }
    let input = b"%{load:macros}\n%include lines\n";
    let active: Vec<_> = Preprocessor::new(input, MacroTable::default(), Mode::Spec)
        .with_include_resolver(&Includes)
        .filter_map(|line| match line.kind {
            LineKind::Active(value) if value.starts_with(b"X:") => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(active, [BString::from(b"X: from-loader")]);
}
