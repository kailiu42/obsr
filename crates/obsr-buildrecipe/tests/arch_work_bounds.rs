//! Work limits and linear-time parsing of large PKGBUILD inputs.

use std::time::{Duration, Instant};

use obsr_buildrecipe::{
    prjconf::read_config,
    recipe::{RecipeError, RecipeInfo, RecipeUsage, arch},
};

// Keep unoptimized builds below the timing guard even on shared CI runners.
const LARGE_INPUT_BYTES: usize = if cfg!(debug_assertions) {
    512 << 10
} else {
    4 << 20
};

fn parse(case: &str, input: &str) -> (Result<RecipeInfo, RecipeError>, RecipeUsage) {
    let config = read_config(b"x86_64", b"");
    let start = Instant::now();
    let parsed = arch::parse_measured(&config, input.as_bytes());
    let elapsed = start.elapsed();
    eprintln!("{case} ({} input bytes): {elapsed:?}", input.len());
    let seconds = if cfg!(debug_assertions) { 10 } else { 1 };
    assert!(
        elapsed <= Duration::from_secs(seconds),
        "{case}: took {elapsed:?}"
    );
    parsed
}

fn push_repeated(input: &mut String, unit: &str, count: usize) {
    for _ in 0..count {
        input.push_str(unit);
    }
}

fn large_input(prefix: &str, unit: &str, suffix: &str) -> (String, usize) {
    let count = (LARGE_INPUT_BYTES - prefix.len() - suffix.len()) / unit.len();
    let mut input = String::with_capacity(LARGE_INPUT_BYTES);
    input.push_str(prefix);
    push_repeated(&mut input, unit, count);
    input.push_str(suffix);
    (input, count)
}

#[test]
fn large_recipes_stay_linear() {
    // Measure serially so these near-limit cases do not compete with each other.
    empty_single_quote_pairs();
    double_quoted_words();
    mixed_quoted_words();
    multiline_array();
    deeply_nested_conditions();
}

fn empty_single_quote_pairs() {
    let (input, _) = large_input("pkgname=(", "''", "selected)\ndepends=(a)\n");
    let info = parse("empty single quote pairs", &input)
        .0
        .expect("adjacent empty quotes are within the work budget");
    assert_eq!(info.name, Some("selected".into()));
    assert_eq!(info.deps, ["a"]);
}

fn double_quoted_words() {
    let (input, words) = large_input("depends=(", "\"a\" ", ")\npkgname=double\n");
    let info = parse("double quoted words", &input)
        .0
        .expect("double quoted words are within the work budget");
    assert_eq!(info.name, Some("double".into()));
    assert_eq!(info.deps.len(), words);
    assert!(info.deps.iter().all(|dep| dep == "a"));
}

fn mixed_quoted_words() {
    let (input, pairs) = large_input("depends=(", "'a' \"b\" ", ")\npkgname=mixed\n");
    let info = parse("mixed quoted words", &input)
        .0
        .expect("mixed quoted words are within the work budget");
    assert_eq!(info.name, Some("mixed".into()));
    assert_eq!(info.deps.len(), pairs * 2);
    let (words, _) = info.deps.as_chunks::<2>();
    assert!(words.iter().all(|[a, b]| a == "a" && b == "b"));
}

fn multiline_array() {
    const LINE: &str = concat!(
        "abcdefghijklmnopqrstuvwxyz",
        "abcdefghijklmnopqrstuvwxyz",
        "abcdefghijk\n",
    );
    let (input, lines) = large_input("depends=(\n", LINE, ")\npkgname=multiline\n");
    let info = parse("multiline array", &input)
        .0
        .expect("the multiline array is within the work budget");
    assert_eq!(info.name, Some("multiline".into()));
    assert_eq!(info.deps.len(), lines);
    assert!(info.deps.iter().all(|dep| dep == LINE.trim_end()));
}

fn deeply_nested_conditions() {
    const DEPTH: usize = LARGE_INPUT_BYTES / 64;
    const IF: &str = "if test -n yes; then\n";
    const ASSIGNMENT: &str = "depends=(first-package second-package third-package)\n";
    const NAME: &str = "pkgname=deep\n";
    const FI: &str = "fi\n";
    let assignments =
        (LARGE_INPUT_BYTES - DEPTH * (IF.len() + FI.len()) - NAME.len()) / ASSIGNMENT.len();
    let mut input = String::with_capacity(LARGE_INPUT_BYTES);
    push_repeated(&mut input, IF, DEPTH);
    push_repeated(&mut input, ASSIGNMENT, assignments);
    input.push_str(NAME);
    push_repeated(&mut input, FI, DEPTH);

    let info = parse("deeply nested conditions", &input)
        .0
        .expect("nested active conditions are within the work budget");
    assert_eq!(info.name, Some("deep".into()));
    assert_eq!(
        info.deps,
        ["first-package", "second-package", "third-package"]
    );
}

#[test]
fn repeated_variable_reads_exhaust_the_work_budget() {
    const VALUE_BYTES: usize = 65_536;
    const REFERENCES: usize = 1_024;
    let mut input = String::with_capacity(VALUE_BYTES + 3 * REFERENCES + 14);
    input.push_str("a=");
    push_repeated(&mut input, "x", VALUE_BYTES);
    input.push_str("\ndepends=(");
    push_repeated(&mut input, "$a ", REFERENCES);
    input.push_str(")\n");

    let (result, usage) = parse("repeated variable reads", &input);
    assert_eq!(result, Err(RecipeError::ResourceLimit));
    assert!((1..=32 << 20).contains(&usage.expansion_bytes), "{usage:?}");
}
