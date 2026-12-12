//! Log cursors count source bytes, not bytes after UTF-8 replacement or JSON escaping.

/// Keep malformed sequences for lossy decoding, but defer a potentially valid
/// trailing scalar until its remaining bytes arrive. At most three bytes wait.
pub(crate) fn complete(bytes: &[u8]) -> &[u8] {
    for (index, &byte) in bytes.iter().enumerate().rev().take(3) {
        if byte & 0xc0 == 0x80 {
            continue;
        }
        if byte >= 0xc2 && str::from_utf8(&bytes[index..]).is_err_and(|e| e.error_len().is_none()) {
            return &bytes[..index];
        }
        break;
    }
    bytes
}

/// Bound the JSON wire size even for control bytes and invalid UTF-8. Charge
/// each non-ASCII byte for a possible U+FFFD, then round down to a boundary.
pub(crate) fn event_prefix(bytes: &[u8], mut budget: usize) -> &[u8] {
    if bytes.len() > budget / 6 {
        for (index, byte) in bytes.iter().enumerate() {
            let cost = match byte {
                0..=31 => 6,
                b'"' | b'\\' => 2,
                128.. => 3,
                _ => 1,
            };
            if cost > budget {
                return complete(&bytes[..index]);
            }
            budget -= cost;
        }
    }
    complete(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_scalars_resume_from_the_first_unsent_source_byte() {
        let input = "xé雪𐀀y";
        for end in 0..=input.len() {
            let prefix = complete(&input.as_bytes()[..end]);
            assert_eq!(prefix, &input.as_bytes()[..input.floor_char_boundary(end)]);
        }
    }

    #[test]
    fn invalid_bytes_never_stall_a_cursor() {
        let bytes = b"\xffx\xf0\x80\x80\xe2\x82";
        let prefix = complete(bytes);
        assert_eq!(prefix, &bytes[..5]);
        assert_eq!(String::from_utf8_lossy(prefix), "�x���");
    }

    #[test]
    fn event_budget_includes_json_escapes_and_replacement_characters() {
        let input = b"\0\xff\"\xe9\x9b\xaa";
        assert_eq!(event_prefix(input, 11), &input[..3]);
        assert_eq!(event_prefix(input, 17), &input[..3]);
        assert_eq!(event_prefix(input, 20), input);
    }
}
