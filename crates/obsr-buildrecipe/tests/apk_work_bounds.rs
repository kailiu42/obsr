//! Work limits and linear-time parsing of large APKBUILD inputs.

use std::time::{Duration, Instant};

use obsr_buildrecipe::{
    prjconf::read_config,
    recipe::{RecipeError, RecipeInfo, RecipeUsage, apk},
};

fn parse(case: &str, input: &[u8]) -> (Result<RecipeInfo, RecipeError>, RecipeUsage) {
    let config = read_config(b"x86_64", b"");
    let start = Instant::now();
    let parsed = apk::parse_measured(&config, input);
    let elapsed = start.elapsed();
    eprintln!("{case} ({} input bytes): {elapsed:?}", input.len());
    assert!(
        elapsed <= Duration::from_secs(10),
        "{case}: took {elapsed:?}"
    );
    parsed
}

fn assert_limited(case: &str, input: &str) {
    assert_eq!(
        parse(case, input.as_bytes()).0,
        Err(RecipeError::ResourceLimit),
        "{case}"
    );
}

fn repeated_input(prefix: &str, unit: &str, count: usize, suffix: &str) -> String {
    let mut input = String::with_capacity(prefix.len() + unit.len() * count + suffix.len());
    input.push_str(prefix);
    for _ in 0..count {
        input.push_str(unit);
    }
    input.push_str(suffix);
    input
}

#[test]
fn ci_unclosed_references_exhaust_work_without_deep_expansion() {
    let (result, usage) = parse(
        "CI unclosed references",
        include_bytes!("../fuzz/regressions/recipe_apkbuild/unclosed-references"),
    );
    assert_eq!(result, Err(RecipeError::ResourceLimit));
    assert!(usage.max_depth <= 1, "{usage:?}");
}

#[test]
fn ci_pattern_replacement_loop_stays_linear() {
    let (result, usage) = parse(
        "CI pattern replacement loop",
        include_bytes!("../fuzz/regressions/recipe_apkbuild/pattern-replacement-loop"),
    );
    let mut info = result.expect("replacing a pattern in an unset variable is within budget");
    // The last arithmetic assignment yields zero; no other metadata is set.
    assert_eq!(info.version.take(), Some("0".into()));
    assert_eq!(info, RecipeInfo::default());
    assert!(usage.expansion_bytes <= 22_000_000, "{usage:?}");
}

#[test]
fn unclosed_references_stay_literal() {
    // Use the measured baseline size in release and amplify it in debug.
    let references = if cfg!(debug_assertions) {
        200_000
    } else {
        40_000
    };
    let prefix = "pkgver=";
    let input = repeated_input(prefix, "${", references, "");
    let (result, _) = parse("unclosed reference line", input.as_bytes());
    let info = result.expect("unclosed references are literal data");
    assert_eq!(
        info.version.as_ref().map(|version| version.as_slice()),
        Some(&input.as_bytes()[prefix.len()..])
    );
}

#[test]
fn case_matching_charges_each_attempt() {
    let input = repeated_input(
        "x=$(printf %01048576d 1)$(printf %01048576d 1)\ncase \"$x\" in\n",
        "*z) ;;\n",
        2_000,
        "*) pkgname=fallback ;;\nesac\n",
    );
    assert_limited("case matching", &input);
}

#[test]
fn parameter_replacement_charges_matching_work() {
    let input = repeated_input(
        "x=$(printf %032768d 1)\nwhile [ 1 -eq 1 ]; do\ny=${x//*",
        "?",
        2_000,
        "b/}\ndone\n",
    );
    assert_limited("parameter replacement matching", &input);
}

#[test]
fn glob_compilation_charges_translated_pattern_length() {
    // Each `a?` translates to five regex bytes. The loop varies the suffix
    // so each of its 100 iterations would compile a distinct ~8 KiB regex.
    let input = repeated_input(
        "pattern=",
        "a?",
        1_638,
        "\nx=a\ni=0\nwhile [ $i -lt 100 ]; do\ny=${x//$pattern$i/}\ni=$((i+1))\ndone\n",
    );
    assert_limited("glob compilation", &input);
}

#[test]
fn arithmetic_charges_repeated_variable_reads() {
    const DIGITS: usize = 100_000;
    const OPERANDS: usize = 20_000;
    let mut input = String::with_capacity(DIGITS + 2 * OPERANDS + 32);
    input.push_str("x=");
    for _ in 0..DIGITS {
        input.push('9');
    }
    input.push_str("\npkgver=$((x");
    for _ in 1..OPERANDS {
        input.push_str("+x");
    }
    input.push_str("))\n");
    assert_limited("arithmetic variable reads", &input);
}

fn chained_test_input(repeats: usize) -> String {
    repeated_input(
        "if [ a",
        " && [ a",
        repeats,
        " && [ -z a ]; then\npkgver=wrong\nelse\npkgname=selected\nfi\n",
    )
}

#[test]
fn chained_tests_keep_the_last_condition() {
    let input = chained_test_input(29_998);
    let (result, _) = parse("chained tests", input.as_bytes());
    let info = result.expect("the long test chain is within the work budget");
    assert_eq!(info.name, Some("selected".into()));
    assert_eq!(info.version, None);
}

#[test]
fn oversized_test_chain_exhausts_capture_work() {
    assert_limited("oversized chained tests", &chained_test_input(39_998));
}

#[test]
fn replayed_condition_captures_are_charged() {
    for (case, prefix, suffix) in [
        (
            "replayed if condition",
            "while [ 1 -eq 1 ]; do\nif [ -n ",
            " ]; then\n:\nfi\ndone\n",
        ),
        (
            "replayed test-and condition",
            "while [ 1 -eq 1 ]; do\n[ -n ",
            " ] && :\ndone\n",
        ),
        (
            "replayed case header",
            "while [ 1 -eq 1 ]; do\ncase ",
            " in\nesac\ndone\n",
        ),
    ] {
        let input = repeated_input(prefix, "a", 64 * 1024, suffix);
        assert_limited(case, &input);
    }
}

#[test]
fn adjacent_empty_quotes_preserve_the_word() {
    // Use the measured baseline size in release and amplify it in debug.
    let pairs = if cfg!(debug_assertions) {
        200_000
    } else {
        40_000
    };
    let input = repeated_input("pkgname=", "''", pairs, "selected\n");
    let (result, _) = parse("adjacent empty quotes", input.as_bytes());
    let info = result.expect("the empty quotes are within the work budget");
    assert_eq!(info.name, Some("selected".into()));
}

#[test]
fn replacement_all_charges_output_before_appending() {
    let input = repeated_input("x=$(printf %0524288d 1)\npkgver=${x//?/", "b", 2_000, "}\n");
    assert_limited("replacement output", &input);
}
