//! RPM spec parsing through the public API.

use bstr::BString;
use obsr_buildrecipe::{
    prjconf::read_config,
    recipe::RecipeContext,
    spec::{SpecOptions, SpecParser},
};
use proptest::prelude::*;

use crate::strategies::{
    preprocess::block,
    spec::{build_dependencies, input, package_metadata, render_conditionals, target_arch},
    token,
};

const ARCH: &[u8] = b"x86_64";
const PROFILES: [(SpecOptions, &str); 2] = [
    (SpecOptions::obs_build(), "-"),
    (SpecOptions::obs_backend(), "!"),
];

fn render_build_requires(deps: &[BString]) -> Vec<u8> {
    let mut text = Vec::new();
    for dep in deps {
        text.extend_from_slice(b"BuildRequires: ");
        text.extend_from_slice(dep);
        text.push(b'\n');
    }
    text
}

fn arches(values: Option<&[&str]>) -> Option<Vec<BString>> {
    values.map(|values| values.iter().copied().map(BString::from).collect())
}

proptest! {
    /// R1: arbitrary and structured specs do not panic and parse deterministically.
    #[test]
    fn spec_parse_is_deterministic(spec in input()) {
        let config = read_config(ARCH, b"");
        let parser = SpecParser::new(&config);
        let context = RecipeContext::default();
        for (options, _) in PROFILES {
            let first = parser.parse(&spec, &context, options);
            let second = parser.parse(&spec, &context, options);
            prop_assert_eq!(first, second, "profile {:?}, input {:?}", options, bstr::BStr::new(&spec));
        }
    }

    /// R1: a parse cannot overwrite project macros for the next recipe.
    #[test]
    fn spec_parse_is_isolated(original in token(), replacement in token()) {
        let config_text = format!("Macros:\n%obsr_test_dep initial-{original}\n:Macros\n");
        let config = read_config(ARCH, config_text.as_bytes());
        let parser = SpecParser::new(&config);
        let context = RecipeContext::default();
        let a = b"Name: first\nBuildRequires: %{obsr_test_dep}\n";
        let b = format!(
            "%define obsr_test_dep changed-{replacement}\nName: second\nBuildRequires: %{{obsr_test_dep}}\n"
        );
        for (options, _) in PROFILES {
            let first = parser.parse(a, &context, options).expect("first spec should parse");
            let other = parser.parse(b.as_bytes(), &context, options).expect("second spec should parse");
            let again = parser.parse(a, &context, options).expect("first spec should parse again");
            prop_assert_eq!(first.deps.as_slice(), [BString::from(format!("initial-{original}"))]);
            prop_assert_eq!(other.deps, [BString::from(format!("changed-{replacement}"))]);
            prop_assert_eq!(first, again, "profile {:?}", options);
        }
    }

    /// S2: qualifiers, conflict prefixes and comparison aliases produce stable dependencies.
    #[test]
    fn spec_dependencies_round_trip(model in build_dependencies(), arch in target_arch()) {
        let config = read_config(arch.as_bytes(), b"");
        let parser = SpecParser::new(&config);
        let context = RecipeContext::default();
        let input = model.render();
        for (options, conflict_prefix) in PROFILES {
            let info = parser.parse(input.as_bytes(), &context, options).expect("generated spec should parse");
            let expected = model.expected(arch, conflict_prefix);
            prop_assert_eq!(&info.deps, &expected, "target {}/{:?}:\n{}", arch, options, input);

            let rendered = render_build_requires(&info.deps);
            let reparsed = parser.parse(&rendered, &context, options).expect("rendered dependencies should parse");
            prop_assert_eq!(reparsed.deps, info.deps, "{}", bstr::BStr::new(&rendered));
        }
    }

    /// S3: only the main preamble supplies architecture lists and the package prefix.
    #[test]
    fn spec_subpackages_and_architectures_match_the_model(model in package_metadata()) {
        let config = read_config(ARCH, b"");
        let parser = SpecParser::new(&config);
        let context = RecipeContext {
            recipe_name: Some(b"fallback.spec"),
            ..RecipeContext::default()
        };
        let options = SpecOptions::obs_build();
        let text = model.render();
        let base = parser.parse(text.as_bytes(), &context, options).expect("generated spec should parse");
        let expected_name = BString::from(model.main.as_deref().unwrap_or("fallback"));
        prop_assert_eq!(base.name.as_ref(), Some(&expected_name), "{}", text);
        prop_assert_eq!(&base.subpacks, &model.expected_subpacks(), "{}", text);
        prop_assert_eq!(&base.exclarch, &arches(model.exclusive.as_deref()), "{}", text);
        prop_assert_eq!(&base.badarch, &arches(model.excluded.as_deref()), "{}", text);

        let text = model.render_with_ignored_arch_tags();
        let extra = parser.parse(text.as_bytes(), &context, options).expect("spec with extra arch tags should parse");
        prop_assert_eq!(extra.subpacks, base.subpacks, "{}", text);
        prop_assert_eq!(extra.exclarch, base.exclarch, "{}", text);
        prop_assert_eq!(extra.badarch, base.badarch, "{}", text);
    }

    /// S4: nested conditionals select dependencies and mark config dependence.
    #[test]
    fn spec_conditionals_select_dependencies(items in block()) {
        let config = read_config(ARCH, b"");
        let parser = SpecParser::new(&config);
        let (text, expected, config_dependent) = render_conditionals(&items);
        let info = parser.parse(text.as_bytes(), &RecipeContext::default(), SpecOptions::obs_build())
            .expect("well-formed conditional spec should parse");
        prop_assert_eq!(info.deps, expected, "{}", text);
        prop_assert_eq!(info.config_dependent, config_dependent, "{}", text);
    }
}
