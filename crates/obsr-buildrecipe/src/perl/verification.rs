//! Proves the Perl byte whitespace class exhaustively and, nightly, that
//! splitting three bytes yields nonempty fields of the total non-space length.
//! Does not cover numeric conversion, formatting or hash-based deduplication.

#[kani::proof]
fn whitespace_matches_perl_byte_class() {
    let byte = kani::any();
    assert_eq!(super::is_space(byte), matches!(byte, 9..=13 | 32));
}

#[cfg(all(kani, obsr_kani_deep))]
#[kani::proof]
#[kani::unwind(5)]
fn split_ws_deep() {
    let bytes: [u8; 3] = kani::any();
    let mut count = 0;
    for word in super::split_ws(&bytes) {
        assert!(!word.is_empty());
        count += word.len();
    }
    assert_eq!(
        count,
        bytes.iter().filter(|&&b| !super::is_space(b)).count()
    );
}
