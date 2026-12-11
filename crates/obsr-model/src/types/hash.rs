use super::name::{NameReason, validated_string};

validated_string!(
    /// A 32-character lower-case hexadecimal MD5 checksum.
    Md5,
    Md5,
    validate_md5
);

validated_string!(
    /// A 64-character lower-case hexadecimal SHA-256 checksum.
    Sha256,
    Sha256,
    validate_sha256
);

validated_string!(
    /// A source checksum: either a 32-character MD5 or a 40-character Git object ID.
    SrcMd5,
    SrcMd5,
    validate_srcmd5
);

impl From<Md5> for SrcMd5 {
    fn from(value: Md5) -> Self {
        Self(value.into())
    }
}

fn validate_md5(value: &str) -> Result<(), NameReason> {
    is_lower_hex(value, 32)
        .then_some(())
        .ok_or(NameReason::InvalidFormat)
}

fn validate_sha256(value: &str) -> Result<(), NameReason> {
    is_lower_hex(value, 64)
        .then_some(())
        .ok_or(NameReason::InvalidFormat)
}

fn validate_srcmd5(value: &str) -> Result<(), NameReason> {
    (is_lower_hex(value, 32) || is_lower_hex(value, 40))
        .then_some(())
        .ok_or(NameReason::InvalidFormat)
}

pub(super) fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
