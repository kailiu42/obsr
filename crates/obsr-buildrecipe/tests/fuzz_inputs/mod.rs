//! Run the same byte input through a fuzz target and its regression replay.

use obsr_buildrecipe::deps::parse_rich_dep;
use obsr_buildrecipe::expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo};
use obsr_buildrecipe::expr::evaluate;
use obsr_buildrecipe::macros::{ExpansionBudget, MacroTable};
use obsr_buildrecipe::prjconf::{combine_configs, read_config};
use obsr_buildrecipe::version::{VersionMode, apk, deb, rpm};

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
        _ => panic!("unknown fuzz target {target:?}"),
    }
}

fn split(input: &[u8], delimiter: u8) -> (&[u8], &[u8]) {
    let mut parts = input.splitn(2, |&byte| byte == delimiter);
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}
