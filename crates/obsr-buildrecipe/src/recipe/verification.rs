//! Kani harnesses for recipe parsing kernels.
//!
//! Proven, within the stated bounds:
//! - `push_percent` encodes a byte as uppercase `%XX` and introduces no word
//!   separator, quote, or variable marker (all bytes); `percent_decode` never
//!   grows its input (3 bytes; 5 in the deep tier).
//! - `trim_space` strips only edge whitespace (6 bytes); `remove_first`
//!   removes zero or exactly the needle length (4-byte haystack, 2-byte needle).
//! - `Budget` charges exactly or reports insufficient budget; a successful
//!   `enter` and matching `leave` restore the depth (arbitrary `usize`).
//! - Debian helpers split the first tag delimiter, consume exactly one leading
//!   whitespace byte on continuations, and strip a nonempty final revision
//!   (6 bytes each).
//! - A single `IfStack` branch requests `elif` evaluation only at count zero.
//!   `else` advances zero to one and one to two; a step preserves the count
//!   bound (up to 8 events).
//! - `split_last` and `basename` return the exact last split and suffix;
//!   recipe name selection does not panic (6 bytes; 8 for deep selection).
//!
//! Not proven here: whole recipe parsing, regex-based recognition, quoting
//! and percent round trips, line splitting, nested condition stacks, or expansion.
//! The parser properties and fuzz targets exercise those behaviors.

use super::{
    RecipeError, RecipeType, basename,
    deb::{continuation, split_tag, upstream_version},
    ifs::IfBranch,
    split_last,
    text::{Budget, hex, percent_decode, push_percent, remove_first, trim_space},
};
use crate::perl::is_space;

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[kani::proof]
#[kani::unwind(5)]
fn push_percent_encodes_one_byte() {
    let byte: u8 = kani::any();
    let mut encoded = Vec::with_capacity(3);
    push_percent(&mut encoded, byte);
    let [b'%', high, low] = encoded.as_slice() else {
        panic!("expected one percent escape");
    };
    assert!(matches!(*high, b'0'..=b'9' | b'A'..=b'F'));
    assert!(matches!(*low, b'0'..=b'9' | b'A'..=b'F'));
    assert_eq!(
        hex(*high).zip(hex(*low)).map(|(h, l)| (h << 4) | l),
        Some(byte)
    );
    assert!(
        encoded
            .iter()
            .all(|&b| !is_space(b) && !matches!(b, b'"' | b'\'' | b'$'))
    );
}

fn check_percent_decode<const N: usize>() {
    let input: [u8; N] = kani::any();
    let input = bytes(&input);
    let skip_nul: bool = kani::any();
    assert!(percent_decode(input, skip_nul).len() <= input.len());
}

#[kani::proof]
#[kani::unwind(5)]
fn percent_decode_does_not_grow() {
    check_percent_decode::<3>();
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(7)]
fn percent_decode_does_not_grow_deep() {
    check_percent_decode::<5>();
}

#[kani::proof]
#[kani::unwind(8)]
fn trim_space_removes_only_edge_whitespace() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let output = trim_space(input);
    let (input_range, output_range) = (input.as_ptr_range(), output.as_ptr_range());
    assert!(input_range.start <= output_range.start && output_range.end <= input_range.end);
    let start = output_range.start as usize - input_range.start as usize;
    assert!(input[..start].iter().all(|&b| is_space(b)));
    assert!(input[start + output.len()..].iter().all(|&b| is_space(b)));
    assert!(output.first().is_none_or(|&b| !is_space(b)));
    assert!(output.last().is_none_or(|&b| !is_space(b)));
}

#[kani::proof]
#[kani::unwind(6)]
fn remove_first_shortens_by_one_needle_or_not_at_all() {
    let (haystack, needle): ([u8; 4], [u8; 2]) = kani::any();
    let (haystack, needle) = (bytes(&haystack), bytes(&needle));
    let mut output = haystack.to_vec();
    remove_first(&mut output, needle);
    assert!(output.len() == haystack.len() || output.len() + needle.len() == haystack.len());
}

#[kani::proof]
fn budget_charge_deducts_exactly_or_rejects() {
    let (bytes, depth, len): (usize, usize, usize) = kani::any();
    let mut budget = Budget {
        bytes,
        depth,
        max_depth: 0,
    };
    let result = budget.charge(len);
    if bytes >= len {
        assert_eq!(result, Ok(()));
        assert_eq!(budget.bytes, bytes - len);
    } else {
        assert_eq!(result, Err(RecipeError::ResourceLimit));
        assert_eq!(budget.bytes, bytes);
    }
    assert_eq!(budget.depth, depth);
}

#[kani::proof]
fn budget_enter_and_leave_restore_depth() {
    let (bytes, depth): (usize, usize) = kani::any();
    let mut budget = Budget {
        bytes,
        depth,
        max_depth: 0,
    };
    let result = budget.enter();
    if depth == 0 {
        assert_eq!(result, Err(RecipeError::ResourceLimit));
    } else {
        assert_eq!(result, Ok(()));
        assert_eq!(budget.depth, depth - 1);
        budget.leave();
    }
    assert_eq!(budget.depth, depth);
    assert_eq!(budget.bytes, bytes);
}

#[kani::proof]
#[kani::unwind(8)]
fn deb_split_tag_uses_first_colon() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    if let Some((tag, rest)) = split_tag(input) {
        assert_eq!(tag.len() + 1 + rest.len(), input.len());
        assert_eq!(tag, &input[..tag.len()]);
        assert_eq!(input[tag.len()], b':');
        assert_eq!(rest, &input[tag.len() + 1..]);
        assert!(tag.iter().all(|&byte| byte != b':'));
    } else {
        assert!(input.iter().all(|&byte| byte != b':'));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn deb_continuation_removes_one_leading_space() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let rest = continuation(input);
    if matches!(input.first(), Some(b'\t'..=b'\r' | b' ')) {
        assert_eq!(rest, Some(&input[1..]));
    } else {
        assert_eq!(rest, None);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn deb_upstream_version_strips_nonempty_final_revision() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let output = upstream_version(input);
    assert_eq!(output, &input[..output.len()]);
    if output.len() < input.len() {
        assert!(output.len() + 1 < input.len());
        assert_eq!(input[output.len()], b'-');
        assert!(input[output.len() + 1..].iter().all(|&byte| byte != b'-'));
    } else if input.last() != Some(&b'-') {
        assert!(input.iter().all(|&byte| byte != b'-'));
    }
}

#[kani::proof]
fn if_branch_steps_preserve_the_event_bound() {
    let condition: bool = kani::any();
    let start = IfBranch::new(condition);
    assert!(start.0 <= 1);
    assert_eq!(start.is_active(), condition);

    // Base case above; assume the bound after up to seven events to check the next step.
    let events: u32 = kani::any_where(|&events| events < 8);
    let count: u32 = kani::any_where(|&count| count <= events);
    let mut elif = IfBranch(count);
    assert_eq!(elif.elif(), count == 0);
    assert!(elif.0 <= events + 1);

    let mut otherwise = IfBranch(count);
    otherwise.otherwise();
    assert!(otherwise.0 <= events + 1);
    if count == 0 {
        assert_eq!(otherwise.0, 1);
    } else if count == 1 {
        assert_eq!(otherwise.0, 2);
    }
    assert_eq!(otherwise.is_active(), count == 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn split_last_uses_last_delimiter() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let delimiter: u8 = kani::any();
    if let Some((prefix, suffix)) = split_last(input, delimiter) {
        assert_eq!(prefix.len() + 1 + suffix.len(), input.len());
        assert_eq!(prefix, &input[..prefix.len()]);
        assert_eq!(input[prefix.len()], delimiter);
        assert_eq!(suffix, &input[prefix.len() + 1..]);
        assert!(suffix.iter().all(|&byte| byte != delimiter));
    } else {
        assert!(input.iter().all(|&byte| byte != delimiter));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn basename_is_the_last_path_component() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let name = basename(input);
    let start = input.len() - name.len();
    assert_eq!(name, &input[start..]);
    assert!(start == 0 || input[start - 1] == b'/');
    assert!(name.iter().all(|&byte| byte != b'/'));
}

#[kani::proof]
#[kani::unwind(8)]
fn recipe_type_selection_does_not_panic() {
    let input: [u8; 6] = kani::any();
    let _ = RecipeType::from_recipe_name(&input);
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(10)]
fn recipe_type_selection_does_not_panic_deep() {
    let input: [u8; 8] = kani::any();
    let _ = RecipeType::from_recipe_name(bytes(&input));
}
