use std::collections::BTreeMap;

use obsr_model::types::FileName;

use super::patch::{TextOutput, text_lines};

const SECTIONS: &[&[u8]] = &[
    b"package",
    b"prep",
    b"build",
    b"install",
    b"check",
    b"clean",
    b"preun",
    b"postun",
    b"pretrans",
    b"posttrans",
    b"pre",
    b"post",
    b"files",
    b"changelog",
    b"description",
    b"triggerpostun",
    b"triggerun",
    b"triggerin",
    b"trigger",
    b"verifyscript",
];

/// Registers a patch in an RPM spec's preamble and adds its application to `%prep`.
pub(crate) fn add(
    spec: &[u8],
    patch_name: &str,
    after: Option<&str>,
    dir: Option<&str>,
    popt: Option<&str>,
) -> Result<Vec<u8>, String> {
    FileName::try_from(patch_name).map_err(|err| err.to_string())?;
    let lines = text_lines(spec)?;
    let preamble_len = lines
        .iter()
        .position(|line| is_section(line))
        .map_or(lines.len(), |index| index + 1);
    let preamble = &lines[..preamble_len];
    let mut declarations = BTreeMap::new();
    for (index, line) in preamble.iter().enumerate() {
        if let Some(number) = tag_number(line, b"patch") {
            declarations.insert(parse_digits(number)?, index);
        }
    }
    let after = after.map(after_number).transpose()?;
    let next_number = |number: i64| {
        number
            .checked_add(1)
            .ok_or_else(|| "patch number is out of range".to_owned())
    };
    let mut number = match after {
        Some(number) => number,
        None => declarations
            .last_key_value()
            .map_or(Ok(0), |(&last, _)| next_number(last))?,
    };
    while declarations.contains_key(&number) {
        number = next_number(number)?;
    }

    let mut anchor = declarations.range(..number).next_back().map(|(_, &i)| i);
    for key in [b"source".as_slice(), b"name"] {
        if anchor.is_some() {
            break;
        }
        for (index, line) in preamble.iter().enumerate() {
            if tag_number(line, key).is_some() {
                anchor = Some(index);
            }
        }
    }
    let anchor = anchor
        .or_else(|| preamble_len.checked_sub(2))
        .ok_or("could not find a place to insert the patch")?;
    // The OBS loop chooses the first occurrence of the anchor text, even for repeated tags.
    let declare_at = preamble[..anchor]
        .iter()
        .position(|line| without_lf(line) == without_lf(preamble[anchor]))
        .unwrap_or(anchor);
    let prep_header = lines
        .iter()
        .enumerate()
        .skip(preamble_len.saturating_sub(1))
        .find_map(|(i, line)| (section(line) == Some(b"prep")).then_some(i))
        .ok_or("specfile has no %prep section")?;
    let prep_start = prep_header + 1;
    let prep_end = lines[prep_start..]
        .iter()
        .position(|line| is_section(line))
        .map_or(lines.len(), |index| prep_start + index);
    let applications = prep_applications(&lines[prep_start..prep_end])?;
    let apply_at = applications
        .iter()
        .rev()
        .find(|(used, _)| after.map_or(**used < number, |after| **used <= after))
        .map(|(_, &index)| index + 1)
        .or_else(|| applications.first_key_value().map(|(_, &index)| index))
        // The next section is part of the upstream scan. With no following section,
        // OBS inserts before the last line at EOF.
        .unwrap_or_else(|| {
            if prep_end == lines.len() {
                (prep_end - prep_start).saturating_sub(1)
            } else {
                prep_end - prep_start
            }
        })
        + prep_start;

    let mut out = TextOutput::default();
    let number = if number == 0 {
        String::new()
    } else {
        number.to_string()
    };
    let declaration = format!("Patch{number}: ");
    for (index, line) in lines.iter().enumerate() {
        if index == apply_at {
            write_application(&mut out, &number, dir, popt)?;
        }
        out.line(line)?;
        if !line.ends_with(b"\n") {
            out.push(b"\n")?;
        }
        if index == declare_at {
            out.push(declaration.as_bytes())?;
            out.push(patch_name.as_bytes())?;
            out.push(b"\n")?;
        }
    }
    if apply_at == lines.len() {
        write_application(&mut out, &number, dir, popt)?;
    }
    Ok(out.finish())
}

fn without_lf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

fn section(line: &[u8]) -> Option<&[u8]> {
    let rest = line.trim_ascii_start().strip_prefix(b"%")?;
    rest.split(|byte| byte.is_ascii_whitespace()).next()
}

fn is_section(line: &[u8]) -> bool {
    section(line).is_some_and(|name| SECTIONS.contains(&name))
}

fn tag_number<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let (matched, rest) = line.split_at_checked(key.len())?;
    if !matched.eq_ignore_ascii_case(key) {
        return None;
    }
    let length = digits(rest);
    rest[length..]
        .trim_ascii_start()
        .starts_with(b":")
        .then_some(&rest[..length])
}

fn digits(input: &[u8]) -> usize {
    input
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count()
}

fn parse_digits(input: &[u8]) -> Result<i64, String> {
    input.iter().try_fold(0i64, |number, &byte| {
        number
            .checked_mul(10)
            .and_then(|n| n.checked_add(i64::from(byte - b'0')))
            .ok_or_else(|| "patch number is out of range".to_owned())
    })
}

fn after_number(after: &str) -> Result<i64, String> {
    let raw = after.trim_ascii_start().as_bytes();
    // Link.pm numerically coerces this XML attribute, using zero for nonnumeric text.
    let (sign, raw) = if let Some(rest) = raw.strip_prefix(b"-") {
        (-1, rest)
    } else {
        (1, raw.strip_prefix(b"+").unwrap_or(raw))
    };
    Ok(sign * parse_digits(&raw[..digits(raw)])?)
}

fn prep_applications(lines: &[&[u8]]) -> Result<BTreeMap<i64, usize>, String> {
    let mut patches = BTreeMap::new();
    let mut blocks = Vec::new();
    let mut patch_blocks = BTreeMap::new();
    let mut depth = 0usize;
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with(b"pushd") {
            if depth == 0 {
                blocks.push(index);
            }
            depth += 1;
        } else if line.starts_with(b"popd") {
            depth = depth
                .checked_sub(1)
                .ok_or("specfile has broken %prep section")?;
            if depth == 0
                && let Some(end) = blocks.last_mut()
            {
                *end = index;
            }
        }

        let Some(start) = line.windows(6).position(|bytes| bytes == b"%patch") else {
            continue;
        };
        let rest = &line[start + 6..];
        let length = digits(rest);
        let mut number = 0;
        if length != 0 {
            number = parse_digits(&rest[..length])?;
            patches.insert(number, index);
        } else {
            let args = || {
                rest.split(|byte| byte.is_ascii_whitespace())
                    .filter(|arg| !arg.is_empty())
            };
            if args().any(|arg| arg == b"-P") {
                let mut args = args().peekable();
                while let Some(arg) = args.next() {
                    if arg == b"-P"
                        && let Some(arg) = args.next_if(|arg| arg.iter().all(u8::is_ascii_digit))
                    {
                        number = parse_digits(arg)?;
                        patches.insert(number, index);
                    }
                }
            } else {
                patches.insert(number, index);
            }
        }
        if depth != 0 {
            patch_blocks.insert(number, blocks.len() - 1);
        }
    }
    if depth != 0 {
        return Err("specfile has broken %prep section".to_owned());
    }
    for (number, index) in &mut patches {
        if let Some(&block) = patch_blocks.get(number) {
            *index = blocks[block];
        }
    }
    Ok(patches)
}

fn write_application(
    out: &mut TextOutput,
    number: &str,
    dir: Option<&str>,
    popt: Option<&str>,
) -> Result<(), String> {
    if let Some(dir) = dir {
        out.push(b"pushd ")?;
        out.push(dir.as_bytes())?;
        out.push(b"\n")?;
    }
    out.push(b"%patch")?;
    out.push(number.as_bytes())?;
    if let Some(popt) = popt.filter(|p| !p.is_empty() && *p != "0") {
        out.push(b" -p")?;
        out.push(popt.as_bytes())?;
    }
    out.push(b"\n")?;
    if dir.is_some() {
        out.push(b"popd\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::add;

    #[test]
    fn inserts_after_the_matching_outer_pushd_and_passes_popt_verbatim() -> Result<(), String> {
        let spec = b"Name: demo\nSource: demo.tar.gz\nPatch0: one\nPatch1: two\nPatch4: four\n\
                     %description\nA demo\n%prep\n%setup\npushd dir\npushd sub\n%patch -P 0\n\
                     popd\npopd\n%patch1\n%patch4\n%build\nmake";
        assert_eq!(
            add(
                spec,
                "three.patch",
                Some("0"),
                Some("somewhere"),
                Some("2 -b .orig")
            )?,
            b"Name: demo\nSource: demo.tar.gz\nPatch0: one\nPatch1: two\nPatch2: three.patch\n\
              Patch4: four\n%description\nA demo\n%prep\n%setup\npushd dir\npushd sub\n\
              %patch -P 0\npopd\npopd\npushd somewhere\n%patch2 -p2 -b .orig\npopd\n\
              %patch1\n%patch4\n%build\nmake\n"
        );
        Ok(())
    }

    #[test]
    fn finds_the_last_source_and_inserts_an_unnumbered_patch() -> Result<(), String> {
        let spec = b"Name: demo\nSource: a\nsource02: b\nBuildRequires: c\n%prep\n%setup\n%build\n";
        assert_eq!(
            add(spec, "first.patch", None, None, Some("0"))?,
            b"Name: demo\nSource: a\nsource02: b\nPatch: first.patch\nBuildRequires: c\n\
              %prep\n%setup\n%patch\n%build\n"
        );
        Ok(())
    }

    #[test]
    fn missing_prep_unbalanced_blocks_and_invalid_names_fail() {
        assert!(add(b"Name: a\n%build\n", "p", None, None, None).is_err());
        assert!(add(b"Name: a\n%prep\npushd a\n", "p", None, None, None).is_err());
        assert!(add(b"Name: a\n%prep\n%build\n", "../p", None, None, None).is_err());
    }
}
