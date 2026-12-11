pub(crate) const DNS_LABEL_PATTERN: &str = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$";
pub(super) const KEY_ID_PATTERN: &str = "^[A-Za-z0-9_-]{1,64}$";

pub(crate) fn is_dns_label(value: &str) -> bool {
    fn is_lowercase_alphanumeric(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }

    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .first()
            .copied()
            .is_some_and(is_lowercase_alphanumeric)
        && bytes.last().copied().is_some_and(is_lowercase_alphanumeric)
        && bytes
            .iter()
            .all(|&byte| is_lowercase_alphanumeric(byte) || byte == b'-')
}

pub(super) fn is_dns_subdomain(value: &str) -> bool {
    value.len() <= 253 && value.split('.').all(is_dns_label)
}

pub(super) fn is_key_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}
