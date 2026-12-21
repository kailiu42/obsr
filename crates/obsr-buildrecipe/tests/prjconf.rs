use bstr::BString;
use obsr_buildrecipe::prjconf::{
    RepositoryFormat, add_distmacro, combine_configs, effective_format, get_target_arch_os,
    read_config,
};

fn words(values: &[&str]) -> Vec<BString> {
    values.iter().copied().map(BString::from).collect()
}

#[test]
fn preinstall_inference_sets_the_missing_repository_format() {
    for (package, expected) in [
        ("rpm", ("spec", "rpm", "rpm-md")),
        ("debianutils", ("dsc", "deb", "debian")),
        ("pacman", ("arch", "arch", "arch")),
    ] {
        let text = format!("Preinstall: {package}\n");
        let config = read_config(b"x86_64", text.as_bytes());
        let format = effective_format(&config).expect("package identifies a supported format");
        assert_eq!(
            (format.recipe(), format.binary(), format.repository()),
            expected,
            "{text}"
        );
    }
}

#[test]
fn apk_requires_explicit_repository_type_without_changing_recipe_inference() {
    for text in [
        "Type: apk\nRepotype: apk",
        "Binarytype: apk\nPreinstall: apk-tools\nRepotype: apk",
        "Preinstall: apk-tools\nRepotype: apk",
        "Type: apk\nBinarytype: apk\nRepotype: apk",
    ] {
        let config = read_config(b"x86_64", text.as_bytes());
        let format = effective_format(&config).expect("the complete APK format is supported");
        assert_eq!(
            (
                format.recipe(),
                format.binary(),
                format.repository(),
                format.binary_suffixes(),
            ),
            ("apk", "apk", "apk", &[".apk"][..]),
            "{text}"
        );
    }
}

#[test]
fn validates_each_effective_format_directive_without_coercing_values() {
    for (text, expected) in [
        ("Type: apk", "APK format requires explicit Repotype: apk"),
        (
            "Preinstall: apk-tools\nRepotype: apk\nRepotype:",
            "APK format requires explicit Repotype: apk",
        ),
        (
            "Type: apk\nBinarytype: rpm\nRepotype: apk",
            "conflicting Binarytype: \"rpm\" (expected \"apk\")",
        ),
        (
            "Type: apk\nRepotype: apk arch",
            "conflicting Repotype: \"arch\" (expected \"apk\")",
        ),
        (
            "Type: spec\nRepotype: apk",
            "conflicting Repotype: \"apk\" (expected \"rpm-md\")",
        ),
        ("", "unsupported Type: \"UNDEFINED\""),
        (
            "Type: dsc\nBinarytype: debian",
            "unsupported Binarytype: \"debian\"",
        ),
        (
            "Type: dsc\nBinarytype: rpm",
            "conflicting Binarytype: \"rpm\" (expected \"deb\")",
        ),
        ("Type: dsc\nRepotype: deb", "unsupported Repotype: \"deb\""),
        (
            "Type: dsc\nRepotype: debian arch",
            "conflicting Repotype: \"arch\" (expected \"debian\")",
        ),
    ] {
        let config = read_config(b"x86_64", text.as_bytes());
        assert_eq!(
            effective_format(&config).err().as_deref(),
            Some(expected),
            "{text}"
        );
    }
}

#[test]
fn explicit_legacy_rpm_repository_type_and_options_keep_the_rpm_family() {
    let config = read_config(
        b"x86_64",
        b"Type: spec\nRepotype: rpm-md-legacy:option rpm-md:other",
    );
    assert_eq!(effective_format(&config), Ok(RepositoryFormat::Rpm));
    assert_eq!(
        config.repotype,
        words(&["rpm-md-legacy:option", "rpm-md:other"])
    );
}

// Characterization inputs follow Build.pm's read_config/combine_configs in
// obs-build 20261204 (a1d70618b41ab5bc2f31985ae20d9af106060745).
#[test]
fn lists_use_per_directive_reset_and_deduplication_rules() {
    let config = read_config(
        b"x86_64",
        b"\
PrEiNsTaLl: rpm shell rm shell !rm\n\
Preinstall: shell !shell shell rpm\n\
VMinstall: formerly !* qemu qemu\n\
Required: compiler compiler\n\
Support: -tools -tools\n\
Keep: a b !a b a\n\
Prefer: a a !a b a b\n\
Ignore: lone lone x:y,z x:tail, a:b,,c,:\n\
Conflict: global global :unnamed a:b,b b:c\n\
RunScripts: script script\n\
IgnoreRebuild: watched !watched other other\n\
AlsoNative: lib lib\n\
OnlyNative: sdk sdk\n\
RepoType: stale\n\
RepoType: rpm-md rpm-md tag\n\
PatternType: one one two\n\
RepoURL: old !* url url\n\
RegistryURL: registry registry\n\
AssetsURL: assets assets\n\
Constraint: old\n\
Constraint: !*\n\
Constraint: linux\t cpu    x86_64\n\
Constraint:\n",
    );

    assert_eq!(config.preinstall, words(&["rpm", "shell"]));
    assert_eq!(config.vminstall, words(&["qemu"]));
    assert_eq!(config.required, words(&["compiler"]));
    assert_eq!(config.support, words(&["-tools"]));
    assert_eq!(config.keep, words(&["b", "a"]));
    assert_eq!(config.prefer, words(&["b", "a", "b"]));
    assert_eq!(
        config.preferh.into_iter().collect::<Vec<_>>(),
        words(&["a", "b"])
    );
    assert_eq!(
        config.ignoreh.into_iter().collect::<Vec<_>>(),
        words(&["a:", "a:b", "a:c", "lone", "x:tail", "x:y", "x:z"])
    );
    assert_eq!(config.conflicth[b":".as_slice()], words(&["global"]));
    assert_eq!(config.conflicth[b"b".as_slice()], words(&["a", "c"]));
    assert_eq!(config.conflicth[b"unnamed".as_slice()], words(&[""]));
    assert_eq!(config.runscripts, words(&["script"]));
    assert_eq!(config.ignorerebuild, words(&["other"]));
    assert_eq!(config.alsonative, words(&["lib", "lib"]));
    assert_eq!(config.onlynative, words(&["sdk", "sdk"]));
    assert_eq!(config.repotype, words(&["rpm-md", "tag"]));
    assert_eq!(config.patterntype, words(&["one", "two"]));
    assert_eq!(config.repourl, words(&["url", "url"]));
    assert_eq!(config.registryurl, words(&["registry", "registry"]));
    assert_eq!(config.assetsurl, words(&["assets", "assets"]));
    assert_eq!(config.constraint, words(&["linux cpu x86_64", ""]));
}

#[test]
fn maps_flags_and_scalars_preserve_directive_precedence_and_bytes() {
    let config = read_config(
        b"x86_64",
        b"\
Type: dsc ignored\n\
BuildEngine: debootstrap ignored\n\
BinaryType: rpm ignored\n\
Release: first second\n\
CICntStart: 004 other\n\
ReleasePrg: /bin/release other\n\
ReleaseSuffix: extra  build\n\
HostArch: x86_64   v3\n\
SingleExport: yes ignored\n\
FileProvides: lost other\n\
FileProvides: !*\n\
FileProvides: /a wrong\n\
FileProvides: /a \xffprovider\n\
FileProvides: /b one\n\
FileProvides: !/b\n\
ExportFilter: !* repo repo\n\
ExportFilter: other old\n\
ExportFilter: other repo\n\
PublishFilter: old\n\
PublishFilter: new new\n\
OptFlags: x86_64 -O2\t -g\n\
OptFlags: aarch64\n\
Order: old !* b:a b:c !b:c\n\
ExpandFlags: old !* module:z module:a module:z verbosity:0 quiet empty:\n\
BuildFlags: buildengine.dsc:chroot buildengine.dsc:debootstrap\n\
PublishFlags: enable :literal mirror:out:side\n",
    );

    assert_eq!(config.recipe_type, "dsc");
    assert_eq!(config.binarytype, "rpm");
    assert_eq!(config.buildengine, Some("debootstrap".into()));
    assert_eq!(config.release, Some("first".into()));
    assert_eq!(config.release_templates, Some(words(&["first", "second"])));
    assert_eq!(config.cicntstart, Some("004".into()));
    assert_eq!(config.releaseprg, Some("/bin/release".into()));
    assert_eq!(config.releasesuffix, Some("extra build".into()));
    assert_eq!(config.hostarch, Some("x86_64 v3".into()));
    assert_eq!(config.singleexport, Some("yes".into()));
    assert_eq!(config.fileprovides.len(), 1);
    assert_eq!(
        config.fileprovides[b"/a".as_slice()],
        [BString::from(b"\xffprovider".as_slice())]
    );
    assert_eq!(
        config.exportfilter[b"!*".as_slice()],
        words(&["repo", "repo"])
    );
    assert_eq!(config.exportfilter[b"other".as_slice()], words(&["repo"]));
    assert_eq!(config.publishfilter, words(&["new", "new"]));
    assert_eq!(config.optflags[b"x86_64".as_slice()], "-O2 -g");
    assert_eq!(config.optflags[b"aarch64".as_slice()], "");
    assert_eq!(
        config.order.keys().cloned().collect::<Vec<_>>(),
        words(&["b:a"])
    );
    assert_eq!(config.modules, Some(words(&["a", "z"])));
    assert!(
        config
            .expandflag(b"quiet")
            .is_some_and(|flag| flag.is_truthy())
    );
    assert!(
        config
            .expandflag(b"verbosity")
            .is_some_and(|flag| !flag.is_truthy())
    );
    assert!(
        config
            .expandflag(b"empty")
            .is_some_and(|flag| !flag.is_truthy())
    );
    assert_eq!(
        config
            .buildflag(b"buildengine.dsc")
            .map(|flag| flag.as_bytes()),
        Some(b"debootstrap".as_slice())
    );
    assert_eq!(
        config.publishflag(b"mirror").map(|flag| flag.as_bytes()),
        Some(b"out:side".as_slice())
    );
    assert!(
        config
            .publishflag(b":literal")
            .is_some_and(|flag| flag.is_truthy())
    );
}

#[test]
fn binary_format_inference_and_empty_default_overrides() {
    for (input, recipe, binary, tool) in [
        (
            b"Preinstall: apk-tools pacman debianutils rpm".as_slice(),
            "spec",
            "rpm",
            Some("createrepo"),
        ),
        (
            b"Preinstall: apk-tools pacman debianutils",
            "dsc",
            "deb",
            Some("dpkg-dev"),
        ),
        (
            b"Preinstall: apk-tools pacman",
            "arch",
            "arch",
            Some("pacman"),
        ),
        (b"Preinstall: apk-tools", "apk", "apk", Some("apk-tools")),
        (
            b"Preinstall: apk-tools\nType: kiwi",
            "kiwi",
            "UNDEFINED",
            None,
        ),
        (
            b"Preinstall: pacman\nType: kiwi",
            "kiwi",
            "arch",
            Some("pacman"),
        ),
        (
            b"Preinstall: rpm\nType: livebuild",
            "livebuild",
            "deb",
            Some("dpkg-dev"),
        ),
        (
            b"Preinstall: rpm\nType: unsupported\nBinaryType: custom",
            "unsupported",
            "custom",
            None,
        ),
    ] {
        let config = read_config(b"x86_64", input);
        let key = b"system-packages:repo-creation".as_slice();
        assert_eq!(config.recipe_type, recipe, "{input:?}");
        assert_eq!(config.binarytype, binary, "{input:?}");
        assert_eq!(
            config.substitute.get(key).map(Vec::as_slice),
            tool.map(|tool| words(&[tool])).as_deref(),
            "{input:?}"
        );
    }
    let config = read_config(
        b"x86_64",
        b"Type: spec\nSubstitute: system-packages:repo-creation\nRelease:\nSingleExport:\n",
    );
    assert_eq!(
        config
            .substitute
            .get(b"system-packages:repo-creation".as_slice()),
        Some(&Vec::new())
    );
    assert_eq!(config.release, None);
    assert_eq!(config.release_templates, Some(Vec::new()));
    assert_eq!(config.singleexport, None);
}

#[test]
fn substitution_is_depth_first_with_exact_duplicate_and_version_rules() {
    let config = read_config(
        b"noarch",
        b"\
Substitute: old target\n\
Substitute: !*\n\
Substitute: removed y\n\
Substitute: !removed\n\
Substitute: app app lib= lib= other= lib\n\
Substitute: other app leaf\n\
Substitute: ignored\n",
    );

    assert_eq!(
        config.substitute[b"app".as_slice()],
        words(&["app", "lib", "other", "lib"])
    );
    assert_eq!(
        config.substitute_vers[b"app".as_slice()],
        [
            ("app".into(), false),
            ("lib".into(), true),
            ("other".into(), true),
            ("lib".into(), false)
        ]
    );
    assert_eq!(
        config.substitute_dependencies(words(&[
            "app >= 2", "ignored", "removed", "old", "app >= 2"
        ])),
        words(&["app >= 2", "app", "lib", "leaf", "removed", "old"]),
    );
    assert_eq!(
        config.substitute_versioned_dependencies([
            ("app".into(), Some(">= 2".into())),
            ("app".into(), Some(">= 3".into())),
            ("ignored".into(), None),
        ]),
        [
            ("app".into(), Some(">= 2".into())),
            ("lib".into(), Some(">= 2".into())),
            ("leaf".into(), None)
        ],
    );
}

#[test]
fn recipe_macro_definitions_are_separate_from_the_config_context() {
    let mut config = read_config(
        b"x86_64",
        b"\
# A comment does not prevent FromScratch.\n\
%define configonly chosen\n\
FromScratch: true\n\
Target: i586-linux extra\n\
DistMacro: fromdist held  \n\
%ifarch x86_64\n\
Preinstall: %{configonly}\n\
%elifarch i586\n\
Preinstall: wrong\n\
%endif\n\
%{?fromdist:Required: wrong}\n\
Macros:\n\
%first dropped\n\
:Macros\n\
Macros:\n\
!\n\
%_target_os custom-OS\n\
%last lineone\\\n\
linetwo\n\
:Macros\n",
    );

    assert_eq!(config.parse_error, None);
    assert_eq!(config.preinstall, words(&["chosen"]));
    assert!(config.required.is_empty());
    assert_eq!(config.target, Some("i586-linux extra".into()));
    assert_eq!(
        config.rawmacros,
        "%_target_os custom-OS\n%last lineone\\\nlinetwo\n"
    );
    assert_eq!(
        config.macros[config.macros.len() - 4..],
        words(&[
            "%define _target_cpu i586",
            "%define fromdist held  ",
            "%define _target_os custom-OS",
            "%define last lineone\nlinetwo",
        ])
    );
    assert_eq!(
        get_target_arch_os(&config),
        (Some(b"i586".as_slice()), Some(b"custom-OS".as_slice()))
    );
    add_distmacro(&mut config, b"_target_cpu armv7hl fallback");
    assert_eq!(get_target_arch_os(&config).0, Some(b"armv7hl".as_slice()));
}

#[test]
fn combine_discards_earlier_configs_but_preserves_explicit_macro_blocks() {
    let combined = combine_configs(&[
        b"Required: removed\nMacros:\n%discarded first",
        b"# comment\nFrOmScRaTcH:\nRequired: base\nMacros:\n%base kept",
        b"%if 0\nMacros:\n%skipped value\n:macros\n%endif\nRequired: child\nMacros:\n%child yes",
        b"Required: end\nMacros:\n%end yes\n",
        b"",
    ]);
    assert_eq!(
        combined,
        "\
# comment\nFrOmScRaTcH:\nRequired: base\n\n\
Macros:\n%base kept\n:Macros\n\n\
%if 0\nMacros:\n%skipped value\n:macros\n%endif\nRequired: child\n\
Required: end\n\nMacros:\n%child yes\n%end yes\n"
    );
    let parsed = read_config(b"noarch", combined.as_ref());
    assert_eq!(parsed.required, words(&["base", "child", "end"]));
    assert_eq!(parsed.rawmacros, "%base kept\n%child yes\n%end yes\n");
}

#[test]
fn misplaced_from_scratch_and_preprocess_errors_are_distinguished() {
    let config = read_config(b"x86_64", b"UnKnOwN: ignored\nFromScratch:\n%if 0\n");
    assert_eq!(
        config.parse_error,
        Some("FromScratch directive must come first".into())
    );
    assert_eq!(
        config.warnings,
        words(&["unknown keyword in config: unknown:"])
    );

    let config = read_config(
        b"x86_64",
        b"#!!line child-\xff.conf:7\n%if 0\nRequired: skipped\n",
    );
    assert_eq!(
        config.parse_error,
        Some(BString::from(
            b"line child-\xff.conf:9: unterminated if/ifarch/ifos statement"
        )),
    );
}

#[test]
fn ternary_diagnostic_preserves_the_source_location_and_expression_bytes() {
    for (input, expected) in [
        (
            b"#!!line child-\xff.conf:7\n%[a?%a\x80".as_slice(),
            b"line child-\xff.conf:8: syntax error while parsing ternary in a?%a\x80".as_slice(),
        ),
        (
            "#!!line café.conf:7\n%[a?%acafé".as_bytes(),
            "line café.conf:8: syntax error while parsing ternary in a?%acafé".as_bytes(),
        ),
    ] {
        let config = read_config(b"x86_64", input);
        assert_eq!(
            config.parse_error.as_ref().map(|error| error.as_slice()),
            Some(expected),
            "{input:?}"
        );
    }
}

#[test]
fn empty_map_lines_do_not_prevent_from_scratch_during_parsing() {
    let config = read_config(
        b"x86_64",
        b"FileProvides:\nSubstitute:\nExportFilter:\nOptFlags:\nFromScratch:\nChangeTarget: i586-linux",
    );
    assert_eq!(config.parse_error, None);
    assert_eq!(get_target_arch_os(&config).0, Some(b"i586".as_slice()));
}

#[test]
fn combine_does_not_reset_on_an_indented_from_scratch() {
    let combined = combine_configs(&[b"Required: base", b" # comment\n FromScratch:"]);
    let config = read_config(b"noarch", combined.as_ref());
    assert_eq!(config.required, words(&["base"]));
    assert_eq!(
        config.parse_error,
        Some("FromScratch directive must come first".into())
    );
}

#[test]
fn canonical_serialization_byte_keys_are_lossless() {
    let config = read_config(
        b"noarch",
        b"Substitute: \xffpkg x=\nSubstitute: \xfepkg y\n",
    );
    let json = serde_json::to_value(&config).expect("non-UTF-8 map keys must serialize");
    assert_eq!(
        json["substitute_vers"],
        serde_json::json!([
            [[254, 112, 107, 103], [[[121], false]]],
            [[255, 112, 107, 103], [[[120], true]]],
        ])
    );
}
