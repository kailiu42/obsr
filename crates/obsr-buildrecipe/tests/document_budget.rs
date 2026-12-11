use std::{cell::Cell, io::Write, time::Instant};

use anyhow::Result;
use bstr::BString;
use obsr_buildrecipe::{
    expr::ExprError,
    macros::{ExpansionBudget, IncludeResolver, MacroError, MacroTable},
    preprocess::{LineKind, Mode, PreprocessError, Preprocessor},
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
