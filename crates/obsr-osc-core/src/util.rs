//! Filename matching and terminal output rules shared by osc commands.

/// Match a Python `fnmatchcase` pattern, including `*` across slash boundaries.
#[must_use]
pub fn fnmatch(mut pattern: &str, mut name: &str) -> bool {
    let mut retry = None;
    while let Some(value) = name.chars().next() {
        if let Some(rest) = pattern.strip_prefix('*') {
            pattern = rest.trim_start_matches('*');
            retry = Some((pattern, name));
            continue;
        }
        if let Some(rest) = consume(pattern, value) {
            pattern = rest;
            name = &name[value.len_utf8()..];
        } else if let Some((rest, candidate)) = retry
            && let Some(next) = candidate.chars().next()
        {
            name = &candidate[next.len_utf8()..];
            pattern = rest;
            retry = Some((rest, name));
        } else {
            return false;
        }
    }
    pattern.trim_start_matches('*').is_empty()
}

fn consume(pattern: &str, value: char) -> Option<&str> {
    let token = pattern.chars().next()?;
    let rest = &pattern[token.len_utf8()..];
    if token == '?' {
        return Some(rest);
    }
    if token == '[' {
        let (negated, class) = rest.strip_prefix('!').map_or((false, rest), |r| (true, r));
        let first = usize::from(class.starts_with(']'));
        if let Some(end) = class[first..].find(']').map(|end| first + end) {
            let mut chars = class[..end].chars().peekable();
            let mut matched = false;
            while let Some(start) = chars.next() {
                if chars.peek() == Some(&'-') {
                    chars.next();
                    if let Some(end) = chars.next() {
                        matched |= (start..=end).contains(&value);
                    } else {
                        matched |= matches!(value, '-') || value == start;
                    }
                } else {
                    matched |= value == start;
                }
            }
            return (matched != negated).then_some(&class[end + 1..]);
        }
    }
    (token == value).then_some(rest)
}

/// Remove terminal controls except the color sequences allowed by upstream osc.
#[must_use]
pub fn sanitize(bytes: &[u8]) -> Vec<u8> {
    const ESC: u8 = b'\x1b';
    let mut output = Vec::with_capacity(bytes.len());
    output.extend(
        bytes
            .iter()
            .copied()
            .filter(|b| !matches!(b, 0..=8 | 11..=12 | 14..=26 | 28..=31)),
    );
    if output.contains(&ESC) {
        strip_escapes(&mut output, |rest| {
            let csi = rest.strip_prefix(b"[")?;
            let parameters = csi
                .iter()
                .take_while(|b| (0x30..=0x3f).contains(*b))
                .count();
            let intermediates = csi[parameters..]
                .iter()
                .take_while(|b| (0x20..=0x2f).contains(*b))
                .count();
            let end = parameters + intermediates;
            csi.get(end)
                .filter(|b| (0x40..=0x7e).contains(*b))
                .map(|_| end + 2)
        });
        // Python's legacy expression is [\x40-x5F], whose range ends at 'x', not '_'.
        strip_escapes(&mut output, |rest| {
            rest.first()
                .filter(|b| matches!(b, b'5' | b'@'..=b'x'))
                .map(|_| 1)
        });
        strip_escapes(&mut output, |_| Some(0));
    }
    output
}

fn strip_escapes(bytes: &mut Vec<u8>, sequence_len: impl Fn(&[u8]) -> Option<usize>) {
    let (mut read, mut write) = (0, 0);
    while read < bytes.len() {
        if bytes[read] == 0x1b {
            let rest = &bytes[read + 1..];
            if let Some(len) = allowed_sgr(rest) {
                bytes.copy_within(read..read + len + 1, write);
                write += len + 1;
                read += len + 1;
                continue;
            }
            if let Some(len) = sequence_len(rest) {
                read += len + 1;
                continue;
            }
        }
        bytes[write] = bytes[read];
        read += 1;
        write += 1;
    }
    bytes.truncate(write);
}

fn allowed_sgr(rest: &[u8]) -> Option<usize> {
    let mut rest = rest.strip_prefix(b"[")?;
    let mut count = 0;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'm' {
            return (count > 0).then_some(count + 2);
        }
        let token_len = match (byte, tail.first()) {
            (b'3' | b'4', Some(b'6' | b'7')) => 2,
            (b'0'..=b'5' | b';', _) => 1,
            _ => return None,
        };
        rest = &rest[token_len..];
        count += token_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{fnmatch, sanitize};

    #[test]
    fn matches_ignored_source_names_with_python_glob_rules() {
        for (pattern, value, expected) in [
            ("*/*.[!a-c]", "dir/sub/x.z", true),
            ("*/*.[!a-c]", "dir/x.a", false),
            ("[z-a]", "z", false),
            ("[]]", "]", true),
            ("[", "[", true),
            ("?", "ä", true),
            ("a?*d", "abd", true),
            ("*.spec", "X.SPEC", false),
        ] {
            assert_eq!(fnmatch(pattern, value), expected, "{pattern} for {value}");
        }
    }

    #[test]
    fn strips_controls_and_retains_allowed_color() {
        // TestSanitization in osc/tests/test_output.py at osc@5471c710.
        assert_eq!(sanitize(&(0..32).collect::<Vec<u8>>()), b"\t\n\r");
        for allowed in [b">\x1b[0m<".as_slice(), b">\x1b[1;31;47m]<"] {
            assert_eq!(sanitize(allowed), allowed);
        }
        assert_eq!(sanitize(b">\x1b[8m<"), b"><");
        assert_eq!(
            sanitize(b"\0abc\x1b[2J\x1b[31mgreen\x1b[0m\x1b]title\x07\x1bz\n\t"),
            b"abc\x1b[31mgreen\x1b[0mtitlez\n\t"
        );
        assert_eq!(
            sanitize(b"\x1b[96m+\x1b[1;47m \x1b[0m"),
            b"+\x1b[1;47m \x1b[0m"
        );
    }
}
