use std::{fmt, time};

use schemars::JsonSchema;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Visitor},
};

/// A configuration duration written with units, for example `30s` or `24h`.
#[derive(Clone, Copy, Debug, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd)]
pub struct Duration(#[schemars(with = "String")] time::Duration);

const SECOND: u128 = 1_000_000_000;
const MINUTE: u128 = 60 * SECOND;
const HOUR: u128 = 60 * MINUTE;
const DAY: u128 = 24 * HOUR;
// Preserve the existing fixed-length units; these are not calendar intervals.
const MONTH: u128 = 2_630_016 * SECOND;
const YEAR: u128 = 31_557_600 * SECOND;

impl Duration {
    pub(crate) const fn from_secs(secs: u64) -> Self {
        Self(time::Duration::from_secs(secs))
    }

    /// Return the duration in the standard library's representation.
    #[must_use]
    pub fn as_std(self) -> time::Duration {
        self.0
    }
}

impl From<Duration> for time::Duration {
    fn from(duration: Duration) -> Self {
        duration.0
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurationVisitor;

        impl Visitor<'_> for DurationVisitor {
            type Value = Duration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a duration string with units, such as 30s")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Duration, E> {
                parse_duration(value)
                    .map(Duration)
                    .ok_or_else(|| E::custom("invalid duration; use units such as 30s"))
            }
        }

        deserializer.deserialize_str(DurationVisitor)
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&DurationText(self.0))
    }
}

fn parse_duration(mut input: &str) -> Option<time::Duration> {
    input = input.trim();
    if input == "0" {
        return Some(time::Duration::ZERO);
    }
    if input.is_empty() {
        return None;
    }

    let mut total = 0_u128;
    while !input.is_empty() {
        let (whole, rest) = split_prefix(input, |ch| ch.is_ascii_digit());
        let whole = whole.parse::<u64>().ok()?;
        let (fraction, rest) = if let Some(rest) = rest.strip_prefix('.') {
            let (digits, rest) = split_prefix(rest, |ch| ch.is_ascii_digit());
            if digits.is_empty() {
                return None;
            }
            (digits, rest)
        } else {
            ("", rest)
        };
        let (unit, rest) = split_prefix(rest.trim_start(), |ch| {
            ch.is_ascii_alphabetic() || ch == 'µ'
        });
        let unit = match unit {
            "nanos" | "nsec" | "ns" => 1,
            "usec" | "us" | "µs" => 1_000,
            "millis" | "msec" | "ms" => 1_000_000,
            "seconds" | "second" | "secs" | "sec" | "s" => SECOND,
            "minutes" | "minute" | "min" | "mins" | "m" => MINUTE,
            "hours" | "hour" | "hr" | "hrs" | "h" => HOUR,
            "days" | "day" | "d" => DAY,
            "weeks" | "week" | "wk" | "wks" | "w" => 7 * DAY,
            "months" | "month" | "M" => MONTH,
            "years" | "year" | "yr" | "yrs" | "y" => YEAR,
            _ => return None,
        };
        // Add decimal places from right to left so no scale factor can overflow.
        // A remainder cannot be canceled by more significant places.
        let fractional_nanos = fraction.bytes().rev().try_fold(0, |nanos, digit| {
            let scaled = nanos + u128::from(digit - b'0') * unit;
            scaled.is_multiple_of(10).then_some(scaled / 10)
        })?;
        total = total.checked_add(u128::from(whole) * unit + fractional_nanos)?;
        input = rest.trim_start();
    }

    let seconds = u64::try_from(total / SECOND).ok()?;
    let nanos = u32::try_from(total % SECOND).ok()?;
    Some(time::Duration::new(seconds, nanos))
}

fn split_prefix(text: &str, mut allowed: impl FnMut(char) -> bool) -> (&str, &str) {
    text.split_at(text.find(|ch| !allowed(ch)).unwrap_or(text.len()))
}

struct DurationText(time::Duration);

impl fmt::Display for DurationText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_zero() {
            return f.write_str("0s");
        }
        let mut nanos = self.0.as_nanos();
        let mut separator = "";
        for (scale, unit, plural) in [
            (YEAR, "year", true),
            (MONTH, "month", true),
            (DAY, "day", true),
            (HOUR, "h", false),
            (MINUTE, "m", false),
            (SECOND, "s", false),
            (1_000_000, "ms", false),
            (1_000, "us", false),
            (1, "ns", false),
        ] {
            let count = nanos / scale;
            if count != 0 {
                let suffix = if plural && count > 1 { "s" } else { "" };
                write!(f, "{separator}{count}{unit}{suffix}")?;
                nanos %= scale;
                separator = " ";
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time;

    use super::Duration;

    #[test]
    fn duration_serialization_round_trips_through_serde() -> serde_json::Result<()> {
        for value in [
            time::Duration::ZERO,
            time::Duration::new(86_461, 123_456_789),
            time::Duration::MAX,
        ] {
            let encoded = serde_json::to_string(&Duration(value))?;
            assert!(encoded.starts_with('"'), "{encoded}");
            assert_eq!(serde_json::from_str::<Duration>(&encoded)?.as_std(), value);
        }
        Ok(())
    }
}
