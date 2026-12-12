//! Run the same byte input through a fuzz target and its regression replay.

use bstr::BString;
use obsr_buildrecipe::deps::parse_rich_dep;
use obsr_buildrecipe::expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo};
use obsr_buildrecipe::expr::evaluate;
use obsr_buildrecipe::macros::{ExpansionBudget, IncludeResolver, MacroTable};
use obsr_buildrecipe::prjconf::{BuildConfig, combine_configs, read_config};
use obsr_buildrecipe::recipe::{RecipeContext, RecipeError, RecipeInfo, apk, arch, deb};
use obsr_buildrecipe::spec::{SpecOptions, SpecParser};
use obsr_buildrecipe::version::{VersionMode, apk, deb, rpm};

// Bound input work separately from the parser's expanded-document limits.
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_SPEC_INPUT_BYTES: usize = 64 * 1024;
const MAX_RECIPE_INPUT_BYTES: usize = 64 * 1024;

pub(crate) fn run(target: &str, input: &[u8]) {
    match target {
        "expr" => {
            if let Ok(value) = evaluate(input) {
                let _ = value.truthy();
                let _ = value.into_bytes();
            }
        }
        "macro_expand" => {
            let mut table = MacroTable::default();
            let mut budget = ExpansionBudget::for_document(input.len());
            for line in input.split(|&byte| byte == b'\n') {
                let _ = table.expand_line_with_budget(line, &mut budget);
            }
        }
        "prjconf" => {
            if input.len() > MAX_CONFIG_BYTES {
                return;
            }
            let layers = input.splitn(4, |&byte| byte == b'\0').collect::<Vec<_>>();
            let combined = combine_configs(&layers);
            let _ = read_config(b"x86_64", &combined);
        }
        "rich_dep" => {
            let _ = parse_rich_dep(input);
        }
        "verscmp" => {
            let (a, b) = split(input, b'\t');
            assert_eq!(
                [rpm(a, b, VersionMode::Full), deb(a, b), apk(a, b)],
                [
                    rpm(b, a, VersionMode::Full).reverse(),
                    deb(b, a).reverse(),
                    apk(b, a).reverse(),
                ],
                "version ordering for {a:?} / {b:?}"
            );
        }
        "expand" => {
            let (args, rows) = split(input, b'\n');
            let request = ExpandRequest::from_args(args.split(|&byte| byte == b'\t'));
            let repo = MemRepo::parse(rows, IntrepoOptions::default());
            let config = read_config(b"noarch", b"Type: spec");
            let _ = BuildExpander::new(&config, &repo).expand(&request);
        }
        "spec" => run_spec(input),
        "recipe_dsc" => run_recipe(deb::parse, input, assert_no_subpacks),
        "recipe_pkgbuild" => run_recipe(arch::parse, input, assert_no_subpacks),
        "recipe_apkbuild" => run_recipe(apk::parse, input, |info| {
            assert!(info.exclarch.is_none(), "APKBUILD must not report exclarch");
        }),
        _ => panic!("unknown fuzz target {target:?}"),
    }
}

/// Checks determinism and output invariants for `recipe NUL prjconf` on two architectures.
fn run_recipe(
    parse: fn(&BuildConfig, &[u8]) -> Result<RecipeInfo, RecipeError>,
    input: &[u8],
    check_info: impl Fn(&RecipeInfo),
) {
    if input.len() > MAX_RECIPE_INPUT_BYTES {
        return;
    }
    let (recipe, prjconf) = split(input, b'\0');
    if prjconf.len() > MAX_CONFIG_BYTES {
        return;
    }
    for arch in [&b"x86_64"[..], b"i586"] {
        let config = read_config(arch, prjconf);
        let first = parse(&config, recipe);
        assert_eq!(
            first,
            parse(&config, recipe),
            "recipe parsing must be deterministic"
        );
        if let Ok(info) = first {
            check_info(&info);
        }
    }
}

fn assert_no_subpacks(info: &RecipeInfo) {
    assert!(
        info.subpacks.is_empty(),
        "dsc and PKGBUILD must not report subpackages"
    );
}

fn run_spec(input: &[u8]) {
    if input.len() > MAX_SPEC_INPUT_BYTES {
        return;
    }
    // spec NUL include.inc NUL macros NUL prjconf; omitted files are unresolved.
    let mut documents = input.splitn(4, |&byte| byte == b'\0');
    let spec = documents.next().unwrap_or_default();
    let includes = SpecIncludes {
        include: documents.next(),
        macros: documents.next(),
    };
    let prjconf = documents.next().unwrap_or_default();
    if prjconf.len() > MAX_CONFIG_BYTES {
        return;
    }
    let config = read_config(b"x86_64", prjconf);
    let parser = SpecParser::new(&config);
    let context = RecipeContext {
        obs_package: Some(b"fuzz"),
        build_flavor: Some(b"tools"),
        recipe_name: Some(b"fuzz.spec"),
        includes: Some(&includes),
    };
    let options = SpecOptions {
        unfiltered_prereqs: true,
        conflict_deps: true,
        with_description: true,
    };
    let first = parser.parse(spec, &context, options);
    assert_eq!(
        first,
        parser.parse(spec, &context, options),
        "repeated spec parses must return identical results"
    );
    if let Ok(info) = first {
        for (tag, arches) in [
            ("ExclusiveArch", &info.exclarch),
            ("ExcludeArch", &info.badarch),
        ] {
            for arch in arches.iter().flatten() {
                // Perl byte whitespace includes vertical tab, unlike ASCII whitespace in Rust.
                assert!(
                    !arch.is_empty()
                        && !arch
                            .iter()
                            .any(|&byte| matches!(byte, b'\t'..=b'\r' | b' ')),
                    "{tag} must contain only nonempty words"
                );
            }
        }
        assert!(
            info.subpacks.iter().all(|name| !name.is_empty()),
            "spec subpacks must not contain empty package names"
        );
    }
}

struct SpecIncludes<'a> {
    include: Option<&'a [u8]>,
    macros: Option<&'a [u8]>,
}

impl IncludeResolver for SpecIncludes<'_> {
    fn resolve(&self, name: &[u8]) -> Option<BString> {
        match name {
            b"include.inc" => self.include,
            b"macros" => self.macros,
            _ => None,
        }
        .map(BString::from)
    }
}

fn split(input: &[u8], delimiter: u8) -> (&[u8], &[u8]) {
    let mut parts = input.splitn(2, |&byte| byte == delimiter);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}
