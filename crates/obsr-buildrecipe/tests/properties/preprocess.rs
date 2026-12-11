//! Conditional preprocessing.

use bstr::BString;
use obsr_buildrecipe::{
    macros::MacroTable,
    preprocess::{LineKind, Mode, Preprocessor},
};
use proptest::prelude::*;

use crate::strategies::preprocess::{block, render};

proptest! {
    /// PP1: well-formed conditionals keep exactly the lines a stack model keeps.
    #[test]
    fn conditionals_keep_the_modelled_lines(
        block in block(),
        mode in prop::sample::select(&[Mode::Config, Mode::Spec][..]),
    ) {
        let (text, expected) = render(&block);
        let kept: Vec<BString> = Preprocessor::new(text.as_bytes(), MacroTable::new(), mode)
            .filter_map(|line| match line.kind {
                LineKind::Active(bytes) => Some(bytes),
                _ => None,
            })
            .collect();
        let expected: Vec<BString> = expected.into_iter().map(BString::from).collect();
        prop_assert_eq!(kept, expected, "{}", text);
    }
}
