use std::fmt::{self, Display};
use std::str::{self, FromStr};

/// A single accepted SysRq key, including a literal ASCII space.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SysrqKey([u8; 1]);

/// The input was not a single supported SysRq key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("expected one sysrq key: 0-9, c, l, p, t, w, z, or space")]
pub struct InvalidSysrqKey;

impl SysrqKey {
    /// Returns the original key without trimming or allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        str::from_utf8(&self.0).expect("SysRq keys are ASCII")
    }
}

impl FromStr for SysrqKey {
    type Err = InvalidSysrqKey;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.as_bytes() {
            [key @ (b'0'..=b'9' | b'c' | b'l' | b'p' | b't' | b'w' | b'z' | b' ')] => {
                Ok(Self([*key]))
            }
            _ => Err(InvalidSysrqKey),
        }
    }
}

impl Display for SysrqKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{InvalidSysrqKey, SysrqKey};

    #[test]
    fn supported_keys_preserve_their_spelling() {
        for input in [
            "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "c", "l", "p", "t", "w", "z", " ",
        ] {
            let key: SysrqKey = input.parse().expect("supported sysrq key");
            assert_eq!(key.as_str(), input, "key {input:?}");
            assert_eq!(key.to_string(), input, "key {input:?}");
        }
    }

    #[test]
    fn unsupported_keys_are_rejected_without_trimming() {
        for input in ["", "ab", "s", "C", ":", "\t", " c", "c ", "  ", "é"] {
            assert_eq!(input.parse::<SysrqKey>(), Err(InvalidSysrqKey), "{input:?}");
        }
    }
}
