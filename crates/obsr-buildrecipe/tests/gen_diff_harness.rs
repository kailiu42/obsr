//! Tests of the generative differential harness without Perl: the oracle is
//! the Rust implementation behind the batch protocol encoding.

mod common;
mod gen_diff;
mod oracle_diff;
#[path = "strategies/mod.rs"]
mod strategies;

use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use serde_json::{Value, json};

use gen_diff::generate::{self, TARGETS, Target};
use gen_diff::inject::Injection;
use gen_diff::oracle::{InProcessOracle, Oracle, Record};
use gen_diff::{Options, Summary};
use oracle_diff::{Field, Registry};

const SEED: u64 = 0x0b5_2026;

fn registry() -> Result<Registry> {
    Registry::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("known-differences.toml"))
}

fn run(options: &Options) -> Result<Summary> {
    let mut factory = || -> Result<Box<dyn Oracle>> { Ok(Box::new(InProcessOracle)) };
    gen_diff::run(options, &registry()?, &mut factory)
}

#[test]
fn in_process_oracle_agrees() -> Result<()> {
    let options = Options {
        cases: 300,
        golden: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")),
        ..Options::new(SEED)
    };
    let summary = run(&options)?;
    assert_eq!(summary.exit_code(), 0, "{summary:#?}");
    assert_eq!(summary.kinds.len(), TARGETS.len());
    for (counts, target) in summary.kinds.iter().zip(TARGETS) {
        assert_eq!(counts.kind, target);
        assert_eq!(
            (counts.completed, counts.same),
            (300, 300),
            "{}",
            target.name()
        );
    }
    Ok(())
}

#[test]
fn generation_is_reproducible() -> Result<()> {
    for target in TARGETS {
        let request = |seed, index| -> Result<Value> {
            let generated = generate::tree(target, seed, index)?.current();
            // Compare the entire request without letting its record id distinguish inputs.
            Ok(serde_json::to_value(Record::new(
                0,
                target.kind(),
                &generated.case,
                &generated.input,
                &generated.layers,
            ))?)
        };
        for index in [0, 7, 1999] {
            assert_eq!(
                request(SEED, index)?,
                request(SEED, index)?,
                "{target:?}:{index}"
            );
        }
        let first = request(SEED, 7)?;
        assert!(
            request(SEED + 1, 7)? != first || request(SEED, 8)? != first,
            "{target:?} ignores the seed and the index"
        );
    }
    Ok(())
}

fn injected(target: Target, injection: Injection) -> Result<(Options, Summary)> {
    let options = Options {
        cases: 300,
        kinds: vec![target],
        injection: Some(injection),
        ..Options::new(SEED)
    };
    let summary = run(&options)?;
    Ok((options, summary))
}

#[test]
fn injected_rpm_tilde_is_minimized() -> Result<()> {
    let (options, summary) = injected(Target::Version, Injection::RpmTilde)?;
    assert_eq!(summary.exit_code(), 1);
    let [group] = summary.groups.as_slice() else {
        panic!("expected one group: {summary:#?}");
    };
    assert_eq!(
        group.signature,
        "version /*/comparisons/*/rpm number/number"
    );
    let minimized = group.minimized.as_ref().expect("minimized");
    assert!(minimized.fresh_process_agrees);
    let input = &minimized.example.generated.input;
    let pair = input.strip_suffix(b"\n").expect("one line");
    assert!(pair.len() <= 3, "{:?}", bstr::BStr::new(input));
    assert!(pair.contains(&b'~'), "{:?}", bstr::BStr::new(input));

    // Replaying the first index regenerates the original input and the group.
    let index = group.original.index;
    let replay = gen_diff::run(
        &Options {
            replay: Some((Target::Version, index)),
            ..options
        },
        &registry()?,
        &mut || -> Result<Box<dyn Oracle>> { Ok(Box::new(InProcessOracle)) },
    )?;
    let [again] = replay.groups.as_slice() else {
        panic!("replay lost the group: {replay:#?}");
    };
    assert_eq!(
        again.original.generated.input,
        group.original.generated.input
    );
    assert_eq!(
        again.minimized.as_ref().map(|m| &m.example.generated.input),
        Some(input)
    );
    Ok(())
}

#[test]
fn injected_prjconf_prefer_order_is_minimized() -> Result<()> {
    let (_, summary) = injected(Target::Prjconf, Injection::PrjconfPreferOrder)?;
    assert_eq!(summary.exit_code(), 1);
    let [group] = summary.groups.as_slice() else {
        panic!("expected one group: {summary:#?}");
    };
    assert_eq!(group.signature, "prjconf /*/config/prefer/* bytes/bytes");
    let minimized = &group
        .minimized
        .as_ref()
        .expect("minimized")
        .example
        .generated;
    let text: Vec<u8> = minimized
        .layers
        .iter()
        .flatten()
        .chain(&minimized.input)
        .copied()
        .collect();
    assert!(
        text.windows(7).any(|w| w == b"Prefer:"),
        "{:?}",
        bstr::BStr::new(&text)
    );
    assert!(text.len() <= 32, "{:?}", bstr::BStr::new(&text));
    Ok(())
}

#[test]
fn injected_deps_order_is_minimized() -> Result<()> {
    for (target, signature) in [
        (Target::Pkgbuild, "pkgbuild /*/result/deps/* bytes/bytes"),
        (Target::Spec, "spec /*/default/result/deps/* bytes/bytes"),
    ] {
        let (_, summary) = injected(target, Injection::DepsOrder)?;
        assert_eq!(summary.exit_code(), 1, "{summary:#?}");
        let [group] = summary.groups.as_slice() else {
            panic!("expected one group for {target:?}: {summary:#?}");
        };
        assert_eq!(group.signature, signature);
        let minimized = group
            .minimized
            .as_ref()
            .expect("dependency order minimized");
        assert!(minimized.fresh_process_agrees, "{target:?}");
        assert!(
            minimized.example.generated.len() < group.original.generated.len(),
            "{target:?} did not shrink the input"
        );
    }
    Ok(())
}

#[test]
fn report_files_are_written() -> Result<()> {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("gen-diff-report");
    for (target, injection) in [
        (Target::Version, Injection::RpmTilde),
        (Target::Pkgbuild, Injection::DepsOrder),
        (Target::Spec, Injection::DepsOrder),
    ] {
        let (_, summary) = injected(target, injection)?;
        let name = target.name();
        let out = root.join(name);
        gen_diff::report::write(&out, &summary)?;
        let markdown = std::fs::read_to_string(out.join("report.md"))?;
        assert!(markdown.contains(&summary.groups[0].signature));
        assert!(markdown.contains(&format!("--replay {name}:")));
        let report: Value = serde_json::from_slice(&std::fs::read(out.join("report.json"))?)?;
        assert_eq!(report["seed"], SEED);
        assert_eq!(report["groups"][0]["kind"], name);
        let case = out.join(format!("cases/{name}-0"));
        assert_eq!(
            common::dump(target.kind(), &case)?,
            serde_json::from_slice::<Value>(&std::fs::read(case.join("perl.json"))?)?,
            "the exported {name} case evaluates to the uninjected output"
        );
    }
    Ok(())
}

#[test]
fn target_budget_carries_forward_unused_time() {
    let budget = Duration::from_secs(11);
    assert_eq!(
        gen_diff::target_budget(budget, Duration::ZERO, 4),
        Duration::from_millis(2750)
    );
    assert_eq!(
        gen_diff::target_budget(budget, Duration::from_secs(2), 3),
        Duration::from_secs(3)
    );
    assert_eq!(
        gen_diff::target_budget(budget, Duration::from_secs(7), 1),
        Duration::from_secs(4)
    );
    assert_eq!(
        gen_diff::target_budget(budget, Duration::from_secs(12), 1),
        Duration::ZERO
    );
}

fn rules(text: &str) -> Result<Registry> {
    let registry: Registry = toml::from_str(text)?;
    registry.validate()?;
    Ok(registry)
}

const FIXTURE: &str = r#"
[[difference]]
id = "fixture"
kind = "macros"
reason = "r"
upstream = "u"
selector.case = "c"
selector.field = "/noarch/lines/0"
selector.perl_output = "x"
selector.rust_error = "e"
"#;

#[test]
fn registry_rules() -> Result<()> {
    registry()?;
    let rule = |body: &str| {
        format!(
            "{FIXTURE}\n[[generated]]\nid = \"g\"\nkind = \"macros\"\nfield = \"/*/lines/*\"\nreason = \"r\"\n{body}"
        )
    };
    let valid = rules(&rule(
        "status = \"intended\"\nsee = \"fixture\"\nrust_error = \"boom\"",
    ))?;
    rules(&rule(
        "status = \"tracked\"\nissue = \"OBSR-1\"\nmatcher = \"expr_version_literal\"",
    ))?;

    for (body, error) in [
        (
            "status = \"tracked\"\nmatcher = \"expr_version_literal\"",
            "issue",
        ),
        (
            "status = \"intended\"\nissue = \"OBSR-1\"\nsee = \"fixture\"\nrust_error = \"e\"",
            "issue",
        ),
        (
            "status = \"intended\"\nrust_error = \"e\"",
            "difference to see",
        ),
        (
            "status = \"intended\"\nsee = \"missing\"\nrust_error = \"e\"",
            "unknown difference",
        ),
        (
            "status = \"intended\"\nsee = \"fixture\"\nmatcher = \"nope\"",
            "unknown matcher",
        ),
        ("status = \"intended\"\nsee = \"fixture\"", "exactly one"),
        (
            "status = \"intended\"\nsee = \"fixture\"\nrust_error = \"e\"\nmatcher = \"rich_empty_version\"",
            "exactly one",
        ),
    ] {
        let message = format!("{:#}", rules(&rule(body)).expect_err(body));
        assert!(message.contains(error), "{body}: {message}");
    }

    let error = |text: &str| json!({"error": text.as_bytes()});
    let perl = json!({"x86_64": {"lines": [{"output": b"1"}]}});
    let field = |rust: &serde_json::Value| -> bool {
        let rust_document = json!({"x86_64": {"lines": [rust]}});
        valid
            .classify(
                "macros",
                &Field {
                    pointer: "/x86_64/lines/0",
                    perl: perl.pointer("/x86_64/lines/0"),
                    rust: Some(rust),
                    perl_document: &perl,
                    rust_document: &rust_document,
                    input: b"%x\n",
                },
            )
            .is_some()
    };
    assert!(field(&error("boom")));
    assert!(!field(&error("boom!")));
    assert!(!field(&json!({"output": b"boom"})));

    let root_rule = rules(
        r#"
difference = []

[[generated]]
id = "spec-error"
kind = "spec"
field = ""
reason = "test whole-case errors"
status = "tracked"
issue = "OBSR-1"
rust_error = "boom"
"#,
    )?;
    let perl = json!({"x86_64": {"default": {"result": {}}}});
    let rust = json!({"error": "boom"});
    let differences = gen_diff::classify::differences(&root_rule, Target::Spec, &perl, &rust, b"")?;
    let [difference] = differences.as_slice() else {
        panic!("expected one difference for a spec error: {differences:?}");
    };
    assert_eq!(difference.pointer, "");
    assert_eq!(
        difference.rule.as_ref().map(|(id, _)| id.as_str()),
        Some("spec-error")
    );
    let rust = json!({"error": "boom!"});
    let differences = gen_diff::classify::differences(&root_rule, Target::Spec, &perl, &rust, b"")?;
    assert!(matches!(
        gen_diff::classify::verdict(&differences),
        gen_diff::classify::Verdict::New(_)
    ));
    Ok(())
}

#[test]
fn named_matchers() -> Result<()> {
    let registry = registry()?;
    let classify = |kind: &str,
                    pointer: &str,
                    perl: &serde_json::Value,
                    rust: &serde_json::Value,
                    input: &[u8]| {
        registry
            .classify(
                kind,
                &Field {
                    pointer,
                    perl: perl.pointer(pointer),
                    rust: rust.pointer(pointer),
                    perl_document: perl,
                    rust_document: rust,
                    input,
                },
            )
            .map(|rule| rule.id.clone())
    };

    let perl = json!({"noarch": {"deps": [{"tree": {"atom": b"a >= "}, "testcase": b"a >= "}]}});
    let rust = json!({"noarch": {"deps": [{"tree": null, "testcase": b"(a >= )"}]}});
    for pointer in ["/noarch/deps/0/tree", "/noarch/deps/0/testcase"] {
        assert_eq!(
            classify("rich", pointer, &perl, &rust, b"(a >= )\n").as_deref(),
            Some("generated-rich-empty-version")
        );
    }
    let perl = json!({"noarch": {"deps": [{"tree": {"atom": b"a"}, "testcase": b"a"}]}});
    assert_eq!(
        classify("rich", "/noarch/deps/0/tree", &perl, &rust, b"(a)\n"),
        None
    );

    let perl = json!({"x86_64": {"lines": [{"output": b"x"}, {"output": b"1"}]}});
    let rust = json!({"x86_64": {"lines": [{"output": b"x"}, {"output": b"0"}]}});
    let input = b"x\n%[v\"ab\" == v\"cd\"]\n";
    assert_eq!(
        classify("macros", "/x86_64/lines/1", &perl, &rust, input).as_deref(),
        Some("expr-version-literal-prefix")
    );
    assert_eq!(
        classify("macros", "/x86_64/lines/1", &perl, &rust, b"x\n%[1 == 2]\n"),
        None
    );

    let error = b"line 1: syntax error in expression".as_slice();
    let perl = json!({"x86_64": {"config": {"parse_error": error, "warnings": [b"unknown keyword in config: a"]}}});
    let rust = json!({"x86_64": {"config": {"parse_error": error, "warnings": []}}});
    let pointer = "/x86_64/config/warnings/0";
    assert_eq!(
        classify("prjconf", pointer, &perl, &rust, b"a %if\n").as_deref(),
        Some("prjconf-inline-if-warning")
    );
    assert_eq!(classify("prjconf", pointer, &perl, &rust, b"%if a\n"), None);
    let rust = json!({"x86_64": {"config": {"warnings": []}}});
    assert_eq!(classify("prjconf", pointer, &perl, &rust, b"a %if\n"), None);
    Ok(())
}

/// Runs the real oracle on the host; needs a clean obs-build checkout.
#[test]
#[ignore = "needs OBS_BUILD_CHECKOUT and Perl"]
fn real_oracle_smoke() -> Result<()> {
    use std::sync::{Arc, Mutex};

    let log = Arc::new(Mutex::new(tempfile_log()?));
    let command = vec![
        concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/run.sh").to_owned(),
        "--batch".to_owned(),
    ];
    let mut factory = || -> Result<Box<dyn Oracle>> {
        Ok(Box::new(gen_diff::oracle::ProcessOracle::new(
            command.clone(),
            Arc::clone(&log),
            Duration::from_secs(30),
        )?))
    };
    let options = Options {
        cases: 100,
        golden: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")),
        ..Options::new(SEED)
    };
    let summary = gen_diff::run(&options, &registry()?, &mut factory)?;
    assert!(summary.infrastructure.is_empty(), "{summary:#?}");
    Ok(())
}

fn tempfile_log() -> Result<std::fs::File> {
    Ok(std::fs::File::create(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("gen-diff-oracle.log"),
    )?)
}
