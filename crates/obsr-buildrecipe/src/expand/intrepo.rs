use bstr::BString;

use crate::{
    deps,
    perl::{is_space, split_ws, unify},
};

use super::{repo::RepoPackage, trim_start};

/// Switches supported by the internal repository reader.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IntrepoOptions {
    /// Drop file dependencies from all dependency fields.
    pub no_file_deps: bool,
    /// Translate rich dependencies and special namespaces to libsolv testcase syntax.
    pub testcase_format: bool,
}

pub(super) fn parse(input: &[u8], options: IntrepoOptions) -> Vec<RepoPackage> {
    let mut packages = Vec::new();
    let mut current_id = &[][..];
    let mut package = RepoPackage::default();
    let mut populated = false;
    for line in input.split(|&b| b == b'\n') {
        let line = trim_start(line);
        let end = line.iter().position(|&b| is_space(b)).unwrap_or(line.len());
        let (key, value) = line.split_at(end);
        let [tag, b':', id @ .., b':'] = key else {
            continue;
        };
        if id.is_empty() || !tag.is_ascii_alphabetic() {
            continue;
        }
        if id != current_id {
            if populated {
                finish(&mut packages, current_id, std::mem::take(&mut package));
                populated = false;
            }
            current_id = id;
        }
        let value = trim_start(value);
        match tag {
            // Upstream's I parser requires an extra colon in the identifier,
            // which in turn makes the identifier ineligible for addpkg. Valid
            // records therefore derive their identity from P and the identifier.
            b'I' => {}
            b'F' if !value.is_empty() => {
                package.location = Some(value.into());
                populated = true;
            }
            b'M' if !value.is_empty() && value != b"0" => {
                package.multiarch = Some(value.into());
                populated = true;
            }
            b'P' | b'R' | b'C' | b'O' | b'r' | b's' => {
                let list = dependencies(value, options);
                match tag {
                    b'P' => package.provides = list,
                    b'R' => package.requires = list,
                    b'C' => package.conflicts = list,
                    b'O' => package.obsoletes = list,
                    b'r' => package.recommends = list,
                    _ => package.supplements = list,
                }
                populated = true;
            }
            _ => {}
        }
    }
    if populated {
        finish(&mut packages, current_id, package);
    }
    packages
}

fn split_once(input: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let at = input.iter().position(|&b| b == delimiter)?;
    Some((&input[..at], &input[at + 1..]))
}

fn id_parts(id: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = id.iter().rposition(|&b| b == b'-')?;
    let stats = &id[at + 1..];
    let (mtime, rest) = split_once(stats, b'/')?;
    let (size, inode) = split_once(rest, b'/')?;
    if [mtime, size, inode]
        .iter()
        .any(|part| part.is_empty() || !part.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let dot = id[..at].iter().rposition(|&b| b == b'.')?;
    Some((&id[..dot], &id[dot + 1..at]))
}

fn finish(packages: &mut Vec<RepoPackage>, id: &[u8], mut package: RepoPackage) {
    let Some((name, arch)) = id_parts(id) else {
        return;
    };
    package.name = name.into();
    if package.arch.is_none() {
        package.arch = Some(arch.into());
    }
    if package.version.is_none() {
        let self_evr = package.provides.iter().rev().find_map(|dep| {
            let rest = dep.strip_prefix(name)?;
            trim_start(rest).strip_prefix(b"=").map(trim_start)
        });
        if let Some(evr) = self_evr {
            let (epoch, version, release) = evr_parts(evr);
            package.epoch = epoch;
            package.version = Some(version);
            package.release = release;
        }
    }
    packages.push(package);
}

fn evr_parts(mut evr: &[u8]) -> (Option<BString>, BString, Option<BString>) {
    let epoch = split_once(evr, b':').and_then(|(epoch, rest)| {
        if epoch.is_empty() || !epoch.iter().all(u8::is_ascii_digit) {
            return None;
        }
        evr = rest;
        Some(epoch.into())
    });
    let release = evr.iter().rposition(|&b| b == b'-').map(|at| {
        let release = &evr[at + 1..];
        evr = &evr[..at];
        release.into()
    });
    (epoch, evr.into(), release)
}

fn dependencies(input: &[u8], options: IntrepoOptions) -> Vec<BString> {
    let mut deps = Vec::new();
    let mut tokens = split_ws(input).peekable();
    while let Some(first) = tokens.next() {
        if options.no_file_deps && first.starts_with(b"/") {
            continue;
        }
        if first.starts_with(b"rpmlib(") {
            tokens.next();
            tokens.next();
            continue;
        }
        let mut dep = if first.starts_with(b"(") {
            deps::shift_rich(&mut std::iter::once(first).chain(tokens.by_ref())).unwrap_or_default()
        } else {
            BString::from(first)
        };
        if !first.starts_with(b"(") {
            while tokens.peek().is_some_and(|s| {
                matches!(
                    s.strip_prefix(b"(").unwrap_or(s).first(),
                    Some(b'<' | b'>' | b'=' | b'|')
                )
            }) {
                let Some(op) = tokens.next() else { break };
                dep.push(b' ');
                dep.extend_from_slice(op);
                dep.push(b' ');
                dep.extend_from_slice(tokens.next().unwrap_or_default());
                normalize_relation(&mut dep);
            }
        }
        if options.testcase_format
            && (first.starts_with(b"(")
                || first.starts_with(b"packageand(")
                || first.starts_with(b"otherproviders("))
        {
            dep = deps::testcase_format(&dep);
        }
        deps.push(dep);
    }
    unify(deps)
}

fn normalize_relation(dep: &mut Vec<u8>) {
    // The Intrepo reader accepts Debian's parenthesized relation and << / >> operators.
    if let Some(open) = dep.windows(2).position(|pair| pair == b" (")
        && let Some(close) = dep.iter().rposition(|&b| b == b')')
        && close > open
    {
        dep.remove(close);
        dep.remove(open + 1);
    }
    if let Some(double) = dep
        .windows(2)
        .position(|pair| matches!(pair, [b'<' | b'>', b'<' | b'>']))
    {
        dep.remove(double);
    }
}
