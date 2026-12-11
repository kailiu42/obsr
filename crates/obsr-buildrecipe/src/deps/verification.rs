//! Kani harnesses for dependency tokenizing kernels.
//!
//! Proven, within the stated input bounds:
//! - `take_nevr` returns a prefix of its input that stops only at whitespace,
//!   `,` or an unmatched `)` (8 bytes).
//! - The rich-dependency `Operator::parse` accepts exactly the seven operator
//!   keywords (7 bytes).
//! - `split` yields an operator of one or two `<`, `=`, `>` bytes, and `flags`
//!   is nonzero exactly for the six valid operators (8 bytes).
//!
//! Not proven here: the whole `parse_rich_dep` parser, which times out even on
//! 4 bytes (see the proptest round trip and the `rich_dep` fuzz target), and
//! the semantics of `matches` (see the proptest properties).

use super::{
    flags, is_relation,
    rich::{Operator, take_nevr},
    split, whitespace,
};

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[kani::proof]
#[kani::unwind(10)]
fn take_nevr_stops_at_a_delimiter() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    let name = take_nevr(input);
    assert!(input.starts_with(name));
    if let Some(&next) = input.get(name.len()) {
        assert!(whitespace(&next) || next == b',' || next == b')');
        if next == b')' {
            let opened = name.iter().filter(|&&b| b == b'(').count();
            let closed = name.iter().filter(|&&b| b == b')').count();
            assert_eq!(opened, closed);
        }
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn rich_operator_keywords_are_exact() {
    const KEYWORDS: [(&[u8], Operator); 7] = [
        (b"and", Operator::And),
        (b"or", Operator::Or),
        (b"if", Operator::If),
        (b"unless", Operator::Unless),
        (b"else", Operator::Else),
        (b"with", Operator::With),
        (b"without", Operator::Without),
    ];
    let input: [u8; 7] = kani::any();
    let input = bytes(&input);
    let expected = KEYWORDS
        .iter()
        .find(|(keyword, _)| *keyword == input)
        .map(|&(_, operator)| operator);
    assert_eq!(Operator::parse(input), expected);
}

#[kani::proof]
#[kani::unwind(10)]
fn split_operator_and_flags_agree() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    let (name, predicate) = split(input);
    assert!(name.len() <= input.len());
    if let Some(predicate) = predicate {
        let operator = predicate.operator;
        assert!((1..=2).contains(&operator.len()));
        assert!(operator.iter().all(is_relation));
        let valid = matches!(operator, b">" | b"=" | b"==" | b">=" | b"<" | b"<=");
        assert_eq!(flags(operator) != 0, valid);
    } else {
        assert_eq!(name, input);
    }
}
