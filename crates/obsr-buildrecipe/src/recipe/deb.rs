//! Debian `.dsc` and `debian/control` parsing, ported from `Build::Deb::parse`.

use std::{collections::BTreeSet, sync::LazyLock};

use bstr::{BString, ByteSlice};

use regex::bytes::Regex;

use super::{
    RecipeError, RecipeInfo, RecipeUsage,
    text::{check_size, lines, regex, remove_first, split, trim_space},
};
use crate::{
    macros::MacroTable,
    perl::{is_space, split_ws},
    prjconf::{BuildConfig, get_target_arch_os},
};

/// OBS scheduler architectures and their Debian names, sorted by OBS name.
const OBS_TO_DEBIAN: [(&[u8], &[u8]); 13] = [
    (b"aarch64", b"arm64"),
    (b"armv4l", b"armel"),
    (b"armv5l", b"armel"),
    (b"armv6l", b"armel"),
    (b"armv7el", b"armel"),
    (b"armv7hl", b"armhf"),
    (b"armv7l", b"armhf"),
    (b"i486", b"i386"),
    (b"i586", b"i386"),
    (b"i686", b"i386"),
    (b"ppc", b"powerpc"),
    (b"ppc64le", b"ppc64el"),
    (b"x86_64", b"amd64"),
];

static FIELD_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"\s*,\s*"));
static ALTERNATIVE_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"\s*\|\s*"));
static WHITESPACE: LazyLock<Regex> = LazyLock::new(|| regex(r"\s+"));
static QUALIFIER_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| regex(r"[\s,]"));
static PROFILE_RESTRICTION: LazyLock<Regex> = LazyLock::new(|| regex(r"\s+<([^>]+)>\z"));
static ARCH_RESTRICTION: LazyLock<Regex> = LazyLock::new(|| regex(r"\A(.*?)\s*\[(.*)\]\z"));
static MULTIARCH_QUALIFIER: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\A([^:\s]*):(?:any|native)(.*)\z"));
static VERSION_PARENS: LazyLock<Regex> = LazyLock::new(|| regex(r" \(([^)]*)\)"));

/// Maps an OBS architecture to its Debian name; no architecture means `all`.
#[must_use]
pub fn basearch(arch: Option<&[u8]>) -> &[u8] {
    match arch {
        None | Some(b"noarch") => b"all",
        Some(arch) => OBS_TO_DEBIAN
            .iter()
            .find(|(obs, _)| *obs == arch)
            .map_or(arch, |(_, debian)| debian),
    }
}

/// Maps a Debian architecture to every OBS architecture with that name.
#[must_use]
pub fn obsarch(arch: &[u8]) -> Vec<&[u8]> {
    let obs: Vec<&[u8]> = OBS_TO_DEBIAN
        .iter()
        .filter(|(_, debian)| *debian == arch)
        .map(|(obs, _)| *obs)
        .collect();
    if obs.is_empty() { vec![arch] } else { obs }
}

struct Target<'a> {
    arch: &'a [u8],
    os: &'a [u8],
    profiles: Vec<BString>,
}

impl Target<'_> {
    fn matches(&self, qualifier: &[u8]) -> bool {
        let os_arch = [self.os, b"-", self.arch].concat();
        let os_any = [self.os, b"-any"].concat();
        let any_arch = [b"any-", self.arch].concat();
        qualifier == self.arch
            || qualifier == b"any"
            || qualifier == os_arch
            || qualifier == os_any
            || qualifier == any_arch
    }
}

/// Parses the first paragraph of a `.dsc` or `debian/control` file.
///
/// # Errors
///
/// Returns an error if the input is too large or the project's
/// `%deb_build_profiles` macro cannot be expanded.
pub fn parse(config: &BuildConfig, input: &[u8]) -> Result<RecipeInfo, RecipeError> {
    parse_measured(config, input).0
}

/// Parses a Debian recipe and returns resource usage even if parsing fails.
pub fn parse_measured(
    config: &BuildConfig,
    input: &[u8],
) -> (Result<RecipeInfo, RecipeError>, RecipeUsage) {
    let result = parse_control(config, input);
    (
        result,
        RecipeUsage {
            input_bytes: input.len(),
            ..RecipeUsage::default()
        },
    )
}

fn parse_control(config: &BuildConfig, input: &[u8]) -> Result<RecipeInfo, RecipeError> {
    check_size(input)?;
    let (arch, os) = get_target_arch_os(config);
    let expanded = MacroTable::from_definitions(&config.macros)
        .expand_line(b"%{?deb_build_profiles}")
        .map_err(|_| RecipeError::ResourceLimit)?;
    let target = Target {
        arch: basearch(arch),
        os: os.unwrap_or(b"linux"),
        profiles: split_ws(&expanded).map(BString::from).collect(),
    };

    let mut control = lines(input);
    if control.len() > 3 && control[0].starts_with(b"-----BEGIN") {
        control.drain(..3);
    }
    let mut control = control.into_iter().peekable();
    let mut info = RecipeInfo::default();
    let mut exclarch = Vec::new();
    while let Some(line) = control.next() {
        if line.is_empty() {
            break;
        }
        let Some((tag, first)) = split_tag(line) else {
            continue;
        };
        let tag = tag.to_ascii_uppercase();
        let mut data = first.to_vec();
        while let Some(rest) = control.peek().copied().and_then(continuation) {
            control.next();
            data.push(b'\n');
            data.extend_from_slice(rest);
        }
        let data = trim_space(&data);
        match tag.as_slice() {
            b"VERSION" => info.version = Some(upstream_version(data).into()),
            b"ARCHITECTURE" => {
                let os_prefix = [target.os, b"-"].concat();
                let archs: Vec<Vec<u8>> = split(&WHITESPACE, data)
                    .into_iter()
                    .map(|arch| {
                        let mut arch = arch.to_vec();
                        remove_first(&mut arch, &os_prefix);
                        remove_first(&mut arch, b"any-");
                        arch
                    })
                    .collect();
                if archs.iter().any(|arch| arch == b"any" || arch == b"all") {
                    continue;
                }
                let unique: BTreeSet<&[u8]> = archs.iter().flat_map(|arch| obsarch(arch)).collect();
                exclarch = unique.into_iter().map(BString::from).collect();
            }
            b"SOURCE" => info.name = Some(data.into()),
            b"BUILD-DEPENDS" | b"BUILD-DEPENDS-INDEP" | b"BUILD-DEPENDS-ARCH" => {
                info.deps.extend(dependencies(data, &target, b""));
            }
            b"BUILD-CONFLICTS" | b"BUILD-IGNORE" | b"BUILD-CONFLICTS-ARCH" => {
                info.deps.extend(dependencies(data, &target, b"-"));
            }
            _ => {}
        }
    }
    info.exclarch = (!exclarch.is_empty()).then_some(exclarch);
    Ok(info)
}

pub(super) fn split_tag(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let index = line.iter().position(|&byte| byte == b':')?;
    Some((&line[..index], &line[index + 1..]))
}

pub(super) fn continuation(line: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = line.split_first()?;
    is_space(first).then_some(rest)
}

pub(super) fn upstream_version(data: &[u8]) -> &[u8] {
    let end = data
        .iter()
        .rposition(|&byte| byte == b'-')
        .filter(|&index| index + 1 < data.len())
        .unwrap_or(data.len());
    &data[..end]
}

fn dependencies<'a>(
    data: &'a [u8],
    target: &'a Target<'_>,
    prefix: &'a [u8],
) -> impl Iterator<Item = BString> + 'a {
    split(&FIELD_SEPARATOR, data)
        .into_iter()
        .filter_map(move |dependency| {
            let needed: Vec<Vec<u8>> = split(&ALTERNATIVE_SEPARATOR, dependency)
                .into_iter()
                .filter_map(|alternative| alternative_for(alternative, target))
                .collect();
            if needed.is_empty() {
                return None;
            }
            let joined = needed.join(&b" | "[..]);
            let joined = VERSION_PARENS.replace_all(&joined, &b" $1"[..]);
            let mut dependency = prefix.to_vec();
            dependency.extend_from_slice(&joined.replace(">>", ">").replace("<<", "<"));
            Some(dependency.into())
        })
}

/// Applies build-profile and architecture restrictions to one alternative.
fn alternative_for(alternative: &[u8], target: &Target<'_>) -> Option<Vec<u8>> {
    let mut alternative = alternative.to_vec();
    if PROFILE_RESTRICTION.is_match(&alternative) {
        let mut excluded = true;
        while let Some(captures) = PROFILE_RESTRICTION.captures(&alternative) {
            let start = captures.get(0).map_or(0, |m| m.start());
            let formula = captures.get(1).map_or(&b""[..], |m| m.as_bytes()).to_vec();
            alternative.truncate(start);
            if excluded && profile_formula_holds(&formula, &target.profiles) {
                excluded = false;
            }
        }
        if excluded {
            return None;
        }
    }
    if let Some(captures) = ARCH_RESTRICTION.captures(&alternative) {
        let qualifiers = captures.get(2).map_or(&b""[..], |m| m.as_bytes());
        let mut negated = false;
        let mut excluded = None;
        for qualifier in split(&QUALIFIER_SEPARATOR, qualifiers) {
            let qualifier = match qualifier.strip_prefix(b"!") {
                Some(rest) => {
                    negated = true;
                    rest
                }
                None => qualifier,
            };
            if excluded.is_none() && !negated {
                excluded = Some(true);
            }
            if negated {
                if target.matches(qualifier) {
                    excluded = Some(true);
                    break;
                }
            } else if target.matches(qualifier) {
                excluded = Some(false);
            }
        }
        if excluded == Some(true) {
            return None;
        }
        let name_end = captures.get(1).map_or(0, |m| m.end());
        alternative.truncate(name_end);
    }
    if let Some(captures) = MULTIARCH_QUALIFIER.captures(&alternative) {
        let mut stripped = captures.get(1).map_or(&b""[..], |m| m.as_bytes()).to_vec();
        stripped.extend_from_slice(captures.get(2).map_or(&b""[..], |m| m.as_bytes()));
        alternative = stripped;
    }
    Some(alternative)
}

/// Evaluates one `<term ...>` list: every term must hold.
fn profile_formula_holds(formula: &[u8], profiles: &[BString]) -> bool {
    split(&WHITESPACE, formula).into_iter().all(|term| {
        let (negated, name) = match term.strip_prefix(b"!") {
            Some(name) => (true, name),
            None => (false, term),
        };
        profiles.iter().any(|profile| profile == name) != negated
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn architecture_names_follow_upstream_tables() {
        assert_eq!(basearch(None), b"all");
        assert_eq!(basearch(Some(b"noarch")), b"all");
        assert_eq!(basearch(Some(b"x86_64")), b"amd64");
        assert_eq!(basearch(Some(b"riscv64")), b"riscv64");
        assert_eq!(
            obsarch(b"armel"),
            [&b"armv4l"[..], b"armv5l", b"armv6l", b"armv7el"]
        );
        assert_eq!(obsarch(b"riscv64"), [&b"riscv64"[..]]);
    }
}
