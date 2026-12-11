//! Expression inputs.

use proptest::prelude::*;

const EXPRESSION_BYTES: &[u8] = b"0123456789 +-*/<>=!&|()?:\"v.abc_%{}";

/// Bytes that are likely to exercise the expression parser.
pub fn expression_bytes() -> impl Strategy<Value = Vec<u8>> {
    super::bytes_from(EXPRESSION_BYTES, 64)
}

/// A comparison operator in expression syntax.
pub fn comparison() -> impl Strategy<Value = &'static str> {
    prop::sample::select(&["<", "<=", "==", "!=", ">", ">="][..])
}

/// A version literal body: no quote, `%` or whitespace.
pub fn version_literal() -> impl Strategy<Value = String> {
    "[0-9a-z.~^+:-]{0,8}"
}
