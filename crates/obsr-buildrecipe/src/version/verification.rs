//! Kani harnesses for the version comparison kernels.
//!
//! Proven, within the stated input bounds:
//! - `evr` does not panic; the epoch is `0` or a nonempty digit string and the
//!   release contains no `-` (6 bytes; 8 bytes in the deep tier).
//! - `number` is antisymmetric (2×4 bytes) and agrees with integer comparison
//!   on digit strings (2×3 bytes).
//! - RPM `class` agrees with the byte kind of every non-separator byte, and
//!   classes sort `~` < end < `^` < letters < digits (all bytes).
//! - RPM `next_segment` makes progress unless it reports the end, and reports
//!   the end exactly for separator-only input (4 bytes).
//! - RPM `segment_order` is antisymmetric (2×2 bytes; 3 bytes in the deep tier).
//! - Debian `rank` is injective, `~` ranks lowest, and the end marker ranks
//!   with NUL, below every other byte except `~` (all bytes).
//! - Apk `segment` does not panic and makes progress unless it reports the end
//!   or an invalid segment (5 bytes).
//! - Apk `cross_class` is antisymmetric for segments of different kinds, and
//!   `suffix_rank` marks exactly the prerelease suffixes (payloads ≤ 3 bytes
//!   plus every known suffix name).
//!
//! Not proven here: transitivity or antisymmetry of the whole `rpm`, `deb` and
//! `apk` comparators (see the proptest properties and the `verscmp` fuzz
//! target; the whole `apk` comparator times out even on 2 bytes), the Debian
//! `Collation` iterator, and the floating-point path of apk `numeric` beyond
//! 2^64.

use super::{
    apk::{Segment as ApkSegment, cross_class, segment, suffix_rank},
    deb::rank,
    evr, number,
    rpm::{Class, class, next_segment, segment_order, separator},
};

/// A nondeterministic byte string of at most `N` bytes.
fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

fn digits<const N: usize>(array: &[u8; N]) -> &[u8] {
    let digits = bytes(array);
    kani::assume(digits.iter().all(u8::is_ascii_digit));
    digits
}

fn check_evr<const N: usize>() {
    let input: [u8; N] = kani::any();
    let input = bytes(&input);
    let (epoch, version, release) = evr(input);
    assert!(epoch == b"0" || (!epoch.is_empty() && epoch.iter().all(u8::is_ascii_digit)));
    assert!(!release.contains(&b'-'));
    assert!(version.len() + release.len() <= input.len());
}

#[kani::proof]
#[kani::unwind(8)]
fn evr_splits_epoch_version_release() {
    check_evr::<6>();
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(10)]
fn evr_splits_epoch_version_release_deep() {
    check_evr::<8>();
}

#[kani::proof]
#[kani::unwind(6)]
fn number_is_antisymmetric() {
    let (left, right): ([u8; 4], [u8; 4]) = kani::any();
    let (left, right) = (bytes(&left), bytes(&right));
    assert_eq!(number(left, right), number(right, left).reverse());
}

#[kani::proof]
#[kani::unwind(5)]
fn number_matches_integer_order() {
    let (left, right): ([u8; 3], [u8; 3]) = kani::any();
    let (left, right) = (digits(&left), digits(&right));
    let value = |digits: &[u8]| {
        digits
            .iter()
            .fold(0_u32, |n, d| n * 10 + u32::from(d - b'0'))
    };
    assert_eq!(number(left, right), value(left).cmp(&value(right)));
}

#[kani::proof]
fn rpm_class_matches_byte_kind() {
    let byte: u8 = kani::any();
    if !separator(&byte) {
        let expected = match byte {
            b'~' => Class::Tilde,
            b'^' => Class::Caret,
            b if b.is_ascii_digit() => Class::Digits,
            b => {
                assert!(b.is_ascii_alphabetic());
                Class::Alpha
            }
        };
        assert_eq!(class(Some(&byte)), expected);
    }
    assert_eq!(class(None), Class::End);
    assert!(Class::Tilde < Class::End);
    assert!(Class::End < Class::Caret);
    assert!(Class::Caret < Class::Alpha);
    assert!(Class::Alpha < Class::Digits);
}

#[kani::proof]
#[kani::unwind(6)]
fn rpm_next_segment_makes_progress() {
    let input: [u8; 4] = kani::any();
    let input = bytes(&input);
    let (segment, rest) = next_segment(input);
    let end = segment.class == Class::End;
    assert_eq!(end, input.iter().all(separator));
    if !end {
        assert!(rest.len() < input.len());
        assert!(!segment.text.is_empty());
    }
    assert!(input.ends_with(rest));
}

fn check_segment_order<const N: usize>() {
    let (left, right): ([u8; N], [u8; N]) = kani::any();
    let (a, _) = next_segment(bytes(&left));
    let (b, _) = next_segment(bytes(&right));
    assert_eq!(segment_order(a, b), segment_order(b, a).reverse());
}

#[kani::proof]
#[kani::unwind(4)]
fn rpm_segment_order_is_antisymmetric() {
    check_segment_order::<2>();
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(5)]
fn rpm_segment_order_is_antisymmetric_deep() {
    check_segment_order::<3>();
}

#[kani::proof]
fn deb_rank_is_injective_with_tilde_first() {
    let (a, b): (u8, u8) = kani::any();
    if a != b {
        assert_ne!(rank(a), rank(b));
    }
    if a != b'~' {
        assert!(rank(b'~') < rank(a));
    }
    // The end marker shares NUL's rank and sorts below every other byte but `~`.
    if a != b'~' && a != 0 {
        assert!(rank(0) < rank(a));
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn apk_segment_makes_progress() {
    let input: [u8; 5] = kani::any();
    let input = bytes(&input);
    let initial: bool = kani::any();
    let (segment, rest) = segment(input, initial);
    match segment {
        ApkSegment::End => assert!(rest.is_empty()),
        ApkSegment::Invalid => assert_eq!(rest, input),
        _ => assert!(rest.len() < input.len()),
    }
}

const SUFFIXES: [&[u8]; 9] = [
    b"alpha", b"beta", b"pre", b"rc", b"cvs", b"svn", b"git", b"hg", b"p",
];

/// A suffix name: either a known name or an arbitrary short word.
fn suffix_name(storage: &[u8; 3]) -> &[u8] {
    if kani::any() {
        SUFFIXES[kani::any_where(|&i: &usize| i < SUFFIXES.len())]
    } else {
        bytes(storage)
    }
}

fn apk_segment<'a>(payload: &'a [u8; 3], extra: &'a [u8; 3]) -> ApkSegment<'a> {
    match kani::any_where(|&kind: &u8| kind < 7) {
        0 => ApkSegment::Digits(bytes(payload)),
        1 => ApkSegment::Letter(kani::any()),
        2 => ApkSegment::Suffix(suffix_name(payload), bytes(extra)),
        3 => ApkSegment::Commit(bytes(payload)),
        4 => ApkSegment::Revision(bytes(payload)),
        5 => ApkSegment::End,
        _ => ApkSegment::Invalid,
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn apk_cross_class_is_antisymmetric() {
    let storage: [[u8; 3]; 4] = kani::any();
    let a = apk_segment(&storage[0], &storage[1]);
    let b = apk_segment(&storage[2], &storage[3]);
    kani::assume(a.class() != b.class());
    assert_eq!(cross_class(a, b), cross_class(b, a).reverse());
}

#[kani::proof]
#[kani::unwind(7)]
fn apk_prerelease_matches_suffix_rank() {
    let storage: [u8; 3] = kani::any();
    let name = suffix_name(&storage);
    assert_eq!(
        ApkSegment::Suffix(name, b"").prerelease(),
        suffix_rank(name) <= 4
    );
}
