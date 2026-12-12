use std::{cell::Cell, io::Write, time::Instant};

use anyhow::Result;
use bstr::BString;
use obsr_buildrecipe::{
    expr::ExprError,
    macros::{ExpansionBudget, IncludeResolver, MacroError, MacroTable},
    preprocess::{LineKind, Mode, PreprocessError, Preprocessor},
    prjconf::read_config,
    recipe::RecipeContext,
    spec::{SpecError, SpecOptions, SpecParser},
};

const LENGTH_MACRO: &[u8] = b"%define sample %[lua:string.len(lua:string.rep(\"x\", 750000))]";

#[test]
fn separate_lines_share_lua_work_even_after_an_error() -> Result<()> {
    let start = Instant::now();
    let mut macros = MacroTable::default();
    let mut budget = ExpansionBudget::for_document(128);
    macros.expand_line_with_budget(LENGTH_MACRO, &mut budget)?;
    for _ in 0..2 {
        assert_eq!(
            macros.expand_line_with_budget(b"%sample", &mut budget)?,
            "750000"
        );
    }
    assert_eq!(
        macros.expand_line_with_budget(b"%sample", &mut budget),
        Err(MacroError::ResourceLimit)
    );
    assert_eq!(
        macros.expand_line_with_budget(b"%[lua:string.len(\"x\")]", &mut budget),
        Err(MacroError::ResourceLimit)
    );
    assert_eq!(
        macros.expand_line_with_budget(
            b"%[lua:string.len(\"x\")]",
            &mut ExpansionBudget::for_document(128)
        )?,
        "1"
    );
    eprintln!("bounded Lua accounting: {:?}", start.elapsed());
    Ok(())
}

#[test]
fn conditions_share_work_with_macro_expansion() {
    let mut input = LENGTH_MACRO.to_vec();
    input.extend_from_slice(
        b"\n%if 0\ninactive\n\
          %elif lua:string.len(lua:string.rep(\"x\", 750000)) == \"750000\"\nfrom-elif\n%endif\n\
          %sample\n\
          %if lua:string.len(lua:string.rep(\"x\", 750000)) == \"750000\"\ninactive\n\
          %else\nfrom-else\n%endif\n\
          %sample\n\
          %if 0\ninactive\n%elif %[lua:string.len(\"x\")]\ninactive\n%endif\n",
    );
    for mode in [Mode::Spec, Mode::Config] {
        let mut preprocessor = Preprocessor::new(&input, MacroTable::default(), mode);
        let active = preprocessor
            .by_ref()
            .filter_map(|line| match line.kind {
                LineKind::Active(text) if !text.is_empty() => Some(text),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            active,
            ["from-elif", "750000", "from-else", "MACRO"].map(BString::from)
        );
        let errors = preprocessor.diagnostics();
        assert_eq!(errors.len(), 3);
        assert_eq!(
            errors[0].error,
            PreprocessError::Expression(ExprError::Limit)
        );
        for error in &errors[1..] {
            assert_eq!(
                error.error,
                PreprocessError::Macro(MacroError::ResourceLimit)
            );
        }
    }
}

#[test]
fn macro_output_is_bounded_across_lines() -> Result<()> {
    let mut input = b"%global big x\n".to_vec();
    for _ in 0..16 {
        writeln!(input, "%global big %{{big}}%{{big}}")?;
    }
    input.extend_from_slice(&b"%big\n".repeat(400));
    let mut preprocessor = Preprocessor::new(&input, MacroTable::default(), Mode::Spec);
    let mut output_bytes = 0;
    let mut rejected = 0;
    for line in preprocessor.by_ref() {
        if let LineKind::Active(text) = line.kind {
            if text == "MACRO" {
                rejected += 1;
            } else {
                output_bytes += text.len();
            }
        }
    }
    assert!((65_536..400 * 65_536).contains(&output_bytes));
    assert_eq!(preprocessor.diagnostics().len(), rejected);
    assert!(rejected > 0);
    Ok(())
}

#[test]
fn steps_accumulate_even_when_the_output_is_small() {
    let mut input = b"%define small ".to_vec();
    input.extend_from_slice(&b"%{?absent}".repeat(512));
    input.push(b'\n');
    input.extend_from_slice(&b"%small\n".repeat(750));
    let mut preprocessor = Preprocessor::new(&input, MacroTable::default(), Mode::Spec);
    let mut rejected = 0;
    for line in preprocessor.by_ref() {
        if matches!(&line.kind, LineKind::Active(text) if text == "MACRO") {
            rejected += 1;
        }
    }
    assert!((1..750).contains(&rejected));
    assert!(
        preprocessor
            .diagnostics()
            .iter()
            .all(|diagnostic| diagnostic.error == MacroError::ResourceLimit.into())
    );
}

#[test]
fn included_and_loaded_bytes_share_the_document_budget() {
    struct Resolver {
        bytes: BString,
        calls: Cell<usize>,
    }

    impl IncludeResolver for Resolver {
        fn resolve(&self, name: &[u8]) -> Option<BString> {
            self.calls.set(self.calls.get() + 1);
            (name == b"part.inc").then(|| self.bytes.clone())
        }
    }

    let mut included = vec![b' '; 1024 * 1024];
    included[0] = b'#';
    included.extend_from_slice(b"\nfrom-include\n");
    let resolver = Resolver {
        bytes: included.into(),
        calls: Cell::new(0),
    };
    let mut input = b"%{load:part.inc}\n".to_vec();
    input.extend_from_slice(&b"%include part.inc\n".repeat(36));
    let mut preprocessor = Preprocessor::new(&input, MacroTable::default(), Mode::Spec)
        .with_include_resolver(&resolver);
    let included = preprocessor
        .by_ref()
        .filter(|line| matches!(&line.kind, LineKind::Active(text) if text == "from-include"))
        .count();
    assert_eq!(included, 31);
    assert_eq!(resolver.calls.get(), 33, "exhaustion stops resolver calls");
    let errors = preprocessor.diagnostics();
    assert_eq!(errors.len(), 5);
    assert!(
        errors
            .iter()
            .all(|d| d.error == MacroError::ResourceLimit.into())
    );
}

#[test]
fn ordinary_large_spec_remains_within_the_document_budget() {
    let mut input = b"%define version 1.2\n".to_vec();
    input.extend_from_slice(&b"BuildRequires: example >= %{version}\n".repeat(20_000));
    let mut preprocessor = Preprocessor::new(&input, MacroTable::default(), Mode::Spec);
    let dependencies = preprocessor
        .by_ref()
        .filter(|line| {
            matches!(&line.kind, LineKind::Active(text) if text == "BuildRequires: example >= 1.2")
        })
        .count();
    assert_eq!(dependencies, 20_000);
    assert!(preprocessor.diagnostics().is_empty());
}

#[test]
fn spec_keeps_parsing_after_preprocessing_and_tag_warnings_fill_the_budget() -> Result<()> {
    let config = read_config(b"x86_64", b"Type: spec");
    let parser = SpecParser::new(&config);
    let mut input = b"Name: example\nSource0: one\nSource0: two\n%define blocked %(no)\n".to_vec();
    input.extend_from_slice(&b"%(no)\n".repeat(4094));
    input.extend_from_slice(b"%{blocked} %{blocked}\nSource0: three\nBuildRequires: kept\n");
    let (result, usage) = parser.parse_measured(
        &input,
        &RecipeContext::default(),
        SpecOptions::obs_backend(),
    );
    let info = result?;
    assert_eq!(info.deps, [BString::from("kept")]);
    assert_eq!(info.diagnostics.len(), 4096);
    assert_eq!(
        info.diagnostics[0],
        "warning: spec file parser line 3: source0 already exists"
    );
    assert_eq!(
        info.diagnostics[4095],
        "warning: spec file parser line 4099: cannot expand %(...)"
    );
    assert_eq!(info.suppressed_diagnostics, 2);
    assert_eq!(usage.diagnostics, 4098);
    Ok(())
}

#[test]
fn spec_keeps_only_the_warning_prefix_that_fits_the_byte_budget() -> Result<()> {
    let config = read_config(b"x86_64", b"Type: spec");
    let parser = SpecParser::new(&config);
    let mut input = b"Name: example\n%define large %[".to_vec();
    input.resize(input.len() + 400 * 1024, b'x');
    input.extend_from_slice(
        b"()]\n%define small %(no)\n%{large} %{large} %{large} %{small}\nBuildRequires: kept\n",
    );
    let (result, usage) = parser.parse_measured(
        &input,
        &RecipeContext::default(),
        SpecOptions::obs_backend(),
    );
    let info = result?;
    assert_eq!(info.deps, [BString::from("kept")]);
    let prefix = b"warning: spec file parser line 4: unsupported expression function ";
    assert_eq!(info.diagnostics.len(), 2);
    for warning in &info.diagnostics {
        assert!(warning.starts_with(prefix));
        assert_eq!(warning.len(), prefix.len() + 400 * 1024);
        assert!(warning[prefix.len()..].iter().all(|&byte| byte == b'x'));
    }
    assert_eq!(info.suppressed_diagnostics, 2);
    assert_eq!(usage.diagnostics, 4);
    Ok(())
}

#[test]
fn suppressing_diagnostics_does_not_hide_a_resource_limit() {
    let config = read_config(b"x86_64", b"Type: spec");
    let parser = SpecParser::new(&config);
    let mut input = b"%(no)\n".repeat(4096);
    input.extend_from_slice(b"%{rep x 1048577}\n");
    let (result, usage) = parser.parse_measured(
        &input,
        &RecipeContext::default(),
        SpecOptions::obs_backend(),
    );
    assert_eq!(result, Err(SpecError::ResourceLimit));
    assert_eq!(usage.diagnostics, 4097);
}
