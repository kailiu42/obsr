use bstr::BString;

use crate::{
    expr::{ExprError, MAX_BYTES},
    perl::{PerlNum, is_space},
};

pub(crate) const WORK_BUDGET: usize = 4 * MAX_BYTES;
const MAX_PATTERN_ATOMS: usize = 64;

pub(crate) fn call(
    name: &[u8],
    args: &[BString],
    budget: &mut usize,
) -> Result<BString, ExprError> {
    if *budget == 0 {
        return Err(ExprError::Limit);
    }
    let string = args.first().map_or(b"".as_slice(), |s| s.as_slice());
    let number = |i, default| {
        args.get(i).map_or(default, |s: &BString| {
            PerlNum::from_prefix(s.as_slice()).as_int()
        })
    };
    charge(budget, string.len())?;
    let result = match name {
        b"lower" => string.to_ascii_lowercase(),
        b"upper" => string.to_ascii_uppercase(),
        b"len" => string.len().to_string().into_bytes(),
        b"reverse" => string.iter().rev().copied().collect(),
        b"rep" => {
            if string.is_empty() {
                return Ok(BString::default());
            }
            let times = number(1, 0).max(0);
            let times = usize::try_from(times).map_err(|_| ExprError::Limit)?;
            let len = string.len().checked_mul(times).ok_or(ExprError::Limit)?;
            if len > MAX_BYTES {
                return Err(ExprError::Limit);
            }
            charge(budget, len)?;
            string.repeat(times)
        }
        b"sub" => {
            let len = i64::try_from(string.len()).map_err(|_| ExprError::Limit)?;
            let offset = |i| match i {
                ..=-1 => len + i,
                0 => 0,
                _ => i - 1,
            };
            let start = offset(number(1, 1)).clamp(0, len) as usize;
            let end = offset(number(2, -1)).saturating_add(1).clamp(0, len) as usize;
            string.get(start..end).unwrap_or_default().to_vec()
        }
        b"gsub" => {
            let [_, pattern, replacement, ..] = args else {
                return Ok(BString::default());
            };
            let count = number(3, i64::MAX).max(0);
            return substitute(string, pattern, replacement, count, budget);
        }
        _ => return Err(ExprError::UnsupportedLua(BString::from(name))),
    };
    Ok(BString::from(result))
}

fn charge(budget: &mut usize, amount: usize) -> Result<(), ExprError> {
    let Some(after) = budget.checked_sub(amount) else {
        *budget = 0;
        return Err(ExprError::Limit);
    };
    *budget = after;
    Ok(())
}

#[derive(Clone, Copy)]
enum Atom {
    Byte(u8),
    Any,
    Digit,
    Space,
    Start,
    End,
}

#[derive(Clone, Copy)]
struct Repeat {
    minimum: usize,
    unbounded: bool,
    lazy: bool,
    possessive: bool,
}

const ONCE: Repeat = Repeat {
    minimum: 1,
    unbounded: false,
    lazy: false,
    possessive: false,
};
type Piece = (Atom, Repeat);

fn pattern(mut input: &[u8]) -> Result<Vec<Piece>, ExprError> {
    let mut pieces: Vec<Piece> = Vec::new();
    let mut seen_special = [false; 128];
    let mut quantified = false;
    let mut modified = false;
    while let Some((&b, rest)) = input.split_first() {
        input = rest;
        // The compatibility layer unquotes only the first occurrence of each
        // of these punctuation characters, not every occurrence as Lua would.
        if matches!(b, b'$' | b'.' | b'+' | b'*' | b'-' | b'?')
            && !std::mem::replace(&mut seen_special[usize::from(b)], true)
        {
            if matches!(b, b'+' | b'*' | b'-' | b'?') {
                let Some((atom, repeat)) = pieces.last_mut() else {
                    return Err(ExprError::Pattern);
                };
                if matches!(atom, Atom::Start | Atom::End) {
                    return Err(ExprError::Pattern);
                }
                if !quantified {
                    *repeat = Repeat {
                        minimum: usize::from(b == b'+'),
                        unbounded: b != b'?',
                        lazy: b == b'-',
                        possessive: false,
                    };
                    quantified = true;
                    modified = b == b'-';
                } else if !modified && matches!(b, b'?' | b'+') {
                    repeat.lazy = b == b'?';
                    repeat.possessive = b == b'+';
                    modified = true;
                } else {
                    return Err(ExprError::Pattern);
                }
                continue;
            }
            let atom = if b == b'.' { Atom::Any } else { Atom::End };
            pieces.push((atom, ONCE));
        } else {
            let atom = match b {
                b'^' if pieces.is_empty() => Atom::Start,
                b'%' if matches!(input.first(), Some(b'd' | b's')) => {
                    let atom = if input[0] == b'd' {
                        Atom::Digit
                    } else {
                        Atom::Space
                    };
                    input = &input[1..];
                    atom
                }
                _ => Atom::Byte(b),
            };
            pieces.push((atom, ONCE));
        }
        quantified = false;
        modified = false;
        if pieces.len() > MAX_PATTERN_ATOMS {
            return Err(ExprError::Limit);
        }
    }
    Ok(pieces)
}

impl Atom {
    fn matches_byte(self, b: u8) -> bool {
        match self {
            Self::Byte(literal) => b == literal,
            Self::Any => b != b'\n',
            Self::Digit => b.is_ascii_digit(),
            Self::Space => is_space(b),
            Self::Start | Self::End => false,
        }
    }
}

fn matches_at(
    pieces: &[Piece],
    string: &[u8],
    at: usize,
    forbidden_end: Option<usize>,
    budget: &mut usize,
) -> Result<Option<usize>, ExprError> {
    charge(budget, 1)?;
    let Some((&(atom, repeat), next)) = pieces.split_first() else {
        return Ok((forbidden_end != Some(at)).then_some(at));
    };
    if matches!(atom, Atom::Start | Atom::End) {
        let matches = match atom {
            Atom::Start => at == 0,
            _ => at == string.len() || string.get(at..) == Some(b"\n"),
        };
        return if matches {
            matches_at(next, string, at, forbidden_end, budget)
        } else {
            Ok(None)
        };
    }
    if repeat.lazy {
        let mut end = at;
        loop {
            if end - at >= repeat.minimum
                && let Some(end) = matches_at(next, string, end, forbidden_end, budget)?
            {
                return Ok(Some(end));
            }
            if (!repeat.unbounded && end != at)
                || !string.get(end).is_some_and(|b| atom.matches_byte(*b))
            {
                return Ok(None);
            }
            charge(budget, 1)?;
            end += 1;
        }
    }
    let mut end = at;
    while string.get(end).is_some_and(|b| atom.matches_byte(*b)) {
        charge(budget, 1)?;
        end += 1;
        if !repeat.unbounded {
            break;
        }
    }
    let start = at + repeat.minimum;
    if repeat.possessive && end >= start {
        return matches_at(next, string, end, forbidden_end, budget);
    }
    for offset in (start..=end).rev() {
        if let Some(end) = matches_at(next, string, offset, forbidden_end, budget)? {
            return Ok(Some(end));
        }
    }
    Ok(None)
}

fn substitute(
    string: &[u8],
    needle: &[u8],
    replacement: &[u8],
    mut count: i64,
    budget: &mut usize,
) -> Result<BString, ExprError> {
    let pieces = pattern(needle)?;
    let anchored = matches!(pieces.first(), Some((Atom::Start, _)));
    let mut output = Vec::new();
    let mut cursor = 0;
    let mut unmatched = 0;
    let mut last_empty = None;
    while cursor <= string.len() && count > 0 && (!anchored || cursor == 0) {
        if let Some(end) = matches_at(&pieces, string, cursor, last_empty, budget)? {
            let new_bytes = cursor - unmatched + replacement.len();
            if output.len().saturating_add(new_bytes) > MAX_BYTES {
                return Err(ExprError::Limit);
            }
            charge(budget, new_bytes)?;
            output.extend_from_slice(&string[unmatched..cursor]);
            output.extend_from_slice(replacement);
            count -= 1;
            unmatched = end;
            last_empty = (end == cursor).then_some(end);
            cursor = end;
        } else {
            cursor += 1;
        }
    }
    if output.len().saturating_add(string.len() - unmatched) > MAX_BYTES {
        return Err(ExprError::Limit);
    }
    output.extend_from_slice(&string[unmatched..]);
    Ok(BString::from(output))
}
