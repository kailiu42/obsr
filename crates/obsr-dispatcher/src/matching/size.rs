use obsr_model::xml::constraints::{ConstraintSize, ConstraintSizeUnit};

fn unit_bytes(unit: ConstraintSizeUnit) -> Option<u64> {
    let shift = match unit {
        ConstraintSizeUnit::KiB => 10,
        ConstraintSizeUnit::MiB => 20,
        ConstraintSizeUnit::GiB => 30,
        ConstraintSizeUnit::TiB => 40,
        _ => return None,
    };
    Some(1 << shift)
}

pub(super) fn integer_bytes(value: u64, unit: ConstraintSizeUnit) -> Option<u64> {
    Some(value.saturating_mul(unit_bytes(unit)?))
}

pub(super) fn minimum_count(value: &str) -> Option<u64> {
    let (negative, digits) = signed(value.trim());
    let count = unsigned_digits(digits.bytes())?;
    Some(if negative { 0 } else { count })
}

pub(super) fn minimum_bytes(size: &ConstraintSize, jobs: u32) -> Option<u64> {
    let text = size.magnitude.trim();
    let jobs = u64::from(jobs.max(1));
    if let Ok(value) = text.parse() {
        return Some(integer_bytes(value, size.unit)?.saturating_mul(jobs));
    }
    let scale = u128::from(unit_bytes(size.unit)?) * u128::from(jobs);
    decimal_bytes(text, scale)
}

fn signed(text: &str) -> (bool, &str) {
    if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else {
        (false, text.strip_prefix('+').unwrap_or(text))
    }
}

fn unsigned_digits(mut digits: impl Iterator<Item = u8>) -> Option<u64> {
    let mut value = u64::from(digits.next()?.checked_sub(b'0')?);
    if value > 9 {
        return None;
    }
    for digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'));
    }
    Some(value)
}

fn exponent(text: &str) -> Option<i64> {
    let (negative, digits) = signed(text);
    let value = i64::try_from(unsigned_digits(digits.bytes())?).unwrap_or(i64::MAX);
    Some(if negative { -value } else { value })
}

// Scale a decimal exactly and round *up* to the minimum number of whole bytes.
// Multiply by job parallelism before rounding, since even a sub-byte rounding
// error per job otherwise turns into a scheduling difference.
fn decimal_bytes(text: &str, scale: u128) -> Option<u64> {
    let (negative, magnitude) = signed(text);
    if magnitude == "INF" {
        return Some(if negative { 0 } else { u64::MAX });
    }
    let (mantissa, exp) = match magnitude.split_once(['e', 'E']) {
        Some((mantissa, power)) => (mantissa, exponent(power)?),
        None => (magnitude, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = whole.bytes().chain(fraction.bytes());
    if mantissa.is_empty()
        || (whole.is_empty() && fraction.is_empty())
        || !digits.clone().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    if negative {
        return Some(0);
    }

    let point = i64::try_from(whole.len()).ok()?.saturating_add(exp);
    let integer_len = usize::try_from(point.max(0)).unwrap_or(usize::MAX);
    let (integer, trailing) = if integer_len <= whole.len() {
        (&whole[..integer_len], &whole[integer_len..])
    } else {
        (whole, "")
    };
    let fraction_split = integer_len.saturating_sub(whole.len()).min(fraction.len());
    let integer =
        unsigned_digits(integer.bytes().chain(fraction[..fraction_split].bytes())).unwrap_or(0);
    let digit_count = whole.len() + fraction.len();
    let extra_zeroes = integer_len.saturating_sub(digit_count);
    let integer = if integer > 0 && extra_zeroes > 0 {
        let power = u32::try_from(extra_zeroes).unwrap_or(u32::MAX);
        integer.saturating_mul(10u64.saturating_pow(power))
    } else {
        integer
    };
    let scaled_integer = u128::from(integer).saturating_mul(scale);

    // Process digits right-to-left as in long multiplication. The accumulator
    // stays below the unit scale (at most 2^40 times a u32 job count).
    let mut fraction_bytes = 0;
    let mut remainder = false;
    for digit in trailing
        .bytes()
        .chain(fraction[fraction_split..].bytes())
        .rev()
    {
        let shifted = fraction_bytes + u128::from(digit - b'0') * scale;
        remainder |= !shifted.is_multiple_of(10);
        fraction_bytes = shifted / 10;
    }
    let mut leading_zeroes = point.saturating_neg();
    while leading_zeroes > 0 && fraction_bytes > 0 {
        remainder |= !fraction_bytes.is_multiple_of(10);
        fraction_bytes /= 10;
        leading_zeroes -= 1;
    }
    let bytes = scaled_integer.saturating_add(fraction_bytes + u128::from(remainder));
    Some(u64::try_from(bytes).unwrap_or(u64::MAX))
}
