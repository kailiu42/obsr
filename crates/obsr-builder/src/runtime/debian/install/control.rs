// SPDX-License-Identifier: GPL-2.0-or-later

use std::cmp::Ordering;

use anyhow::{Context as _, Result, bail, ensure};

pub(super) struct Control {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) arch: String,
    pub(super) any_arch: bool,
    pub(super) pre_depends: Vec<Vec<Relation>>,
    pub(super) depends: Vec<Vec<Relation>>,
    pub(super) provides: Vec<Relation>,
}

#[derive(Default)]
struct Fields {
    name: Option<String>,
    version: Option<String>,
    arch: Option<String>,
    multi_arch: Option<String>,
    pre_depends: Option<String>,
    depends: Option<String>,
    provides: Option<String>,
}

impl Fields {
    fn parse(text: &str) -> Result<Self> {
        let mut fields = Self::default();
        let mut current: Option<&mut String> = None;
        let mut in_stanza = false;
        let mut ended = false;
        for line in text.lines() {
            if line.trim().is_empty() {
                ended |= in_stanza;
                continue;
            }
            ensure!(!ended, "multiple Debian binary control stanzas");
            if line.starts_with([' ', '\t']) {
                ensure!(in_stanza, "unexpected Debian control continuation");
                if let Some(value) = current.as_deref_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                }
                continue;
            }
            let (field, value) = line
                .split_once(':')
                .context("malformed Debian control field")?;
            ensure!(
                !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_graphic()),
                "invalid Debian control field name"
            );
            in_stanza = true;
            let select = |key: &str| field.eq_ignore_ascii_case(key);
            let slot = if select("Package") {
                &mut fields.name
            } else if select("Version") {
                &mut fields.version
            } else if select("Architecture") {
                &mut fields.arch
            } else if select("Multi-Arch") {
                &mut fields.multi_arch
            } else if select("Pre-Depends") {
                &mut fields.pre_depends
            } else if select("Depends") {
                &mut fields.depends
            } else if select("Provides") {
                &mut fields.provides
            } else {
                current = None;
                continue;
            };
            ensure!(slot.is_none(), "duplicate Debian control field {field}");
            current = Some(slot.insert(value.trim().to_owned()));
        }
        Ok(fields)
    }

    fn identity(&mut self) -> Result<(String, String, String)> {
        let name = self.name.take().context("missing Debian Package")?;
        let version = self.version.take().context("missing Debian Version")?;
        let arch = self.arch.take().context("missing Debian Architecture")?;
        ensure!(package_name(&name), "invalid Debian package name {name:?}");
        ensure!(architecture(&arch), "invalid Debian architecture {arch:?}");
        Version::parse(&version)?;
        Ok((name, version, arch))
    }
}

pub(super) fn identity(text: &str) -> Result<(String, String, String)> {
    Fields::parse(text)?.identity()
}

impl Control {
    pub(super) fn parse(text: &str) -> Result<Self> {
        let mut fields = Fields::parse(text)?;
        let (name, version, arch) = fields.identity()?;
        let any_arch = match fields.multi_arch.as_deref() {
            None | Some("no" | "same" | "foreign") => false,
            Some("allowed") => true,
            Some(value) => bail!("invalid Debian Multi-Arch value {value:?}"),
        };
        let provides = fields
            .provides
            .iter()
            .filter(|value| !value.is_empty())
            .flat_map(|value| value.split(','))
            .map(|value| {
                let provided = Relation::parse(value)?;
                ensure!(
                    provided.arch.is_none()
                        && provided
                            .version
                            .as_ref()
                            .is_none_or(|(op, _)| *op == Op::Equal),
                    "invalid Debian Provides relation {value:?}"
                );
                Ok(provided)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            name,
            version,
            arch,
            any_arch,
            pre_depends: relations(fields.pre_depends.as_deref())?,
            depends: relations(fields.depends.as_deref())?,
            provides,
        })
    }
}

pub(super) struct Relation {
    pub(super) name: String,
    pub(super) arch: Option<String>,
    version: Option<(Op, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Earlier,
    EarlierOrEqual,
    Equal,
    LaterOrEqual,
    Later,
}

impl Relation {
    fn parse(text: &str) -> Result<Self> {
        let (qualified, constraint) = match text.trim().split_once('(') {
            Some((qualified, constraint)) => {
                let constraint = constraint
                    .trim()
                    .strip_suffix(')')
                    .context("unterminated Debian version constraint")?;
                (qualified.trim(), Some(constraint.trim()))
            }
            None => (text.trim(), None),
        };
        let (name, arch) = qualified
            .split_once(':')
            .map_or((qualified, None), |(name, arch)| (name, Some(arch)));
        ensure!(
            package_name(name) && arch.is_none_or(architecture),
            "invalid Debian package relation {text:?}"
        );
        let version = constraint.map(Self::constraint).transpose()?;
        Ok(Self {
            name: name.to_owned(),
            arch: arch.map(str::to_owned),
            version,
        })
    }

    fn constraint(text: &str) -> Result<(Op, String)> {
        let split = text
            .find(|c: char| !matches!(c, '<' | '=' | '>'))
            .context("missing Debian version in constraint")?;
        let (operator, version) = text.split_at(split);
        let operator = match operator {
            "<<" => Op::Earlier,
            "<=" => Op::EarlierOrEqual,
            "=" => Op::Equal,
            ">=" => Op::LaterOrEqual,
            ">>" => Op::Later,
            _ => bail!("invalid Debian version operator {operator:?}"),
        };
        let version = version.trim();
        Version::parse(version)?;
        Ok((operator, version.to_owned()))
    }

    pub(super) fn provided_version(&self) -> Option<&str> {
        self.version.as_ref().map(|(_, version)| version.as_str())
    }

    pub(super) fn accepts(&self, provided: Option<&str>) -> Result<bool> {
        let Some((op, required)) = &self.version else {
            return Ok(true);
        };
        let Some(provided) = provided else {
            return Ok(false);
        };
        let order = Version::parse(provided)?.cmp(Version::parse(required)?);
        Ok(match op {
            Op::Earlier => order.is_lt(),
            Op::EarlierOrEqual => !order.is_gt(),
            Op::Equal => order.is_eq(),
            Op::LaterOrEqual => !order.is_lt(),
            Op::Later => order.is_gt(),
        })
    }
}

fn relations(text: Option<&str>) -> Result<Vec<Vec<Relation>>> {
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(Vec::new());
    };
    text.split(',')
        .map(|group| group.split('|').map(Relation::parse).collect())
        .collect()
}

fn package_name(name: &str) -> bool {
    name.len() >= 2
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        })
}

fn architecture(arch: &str) -> bool {
    !arch.is_empty()
        && arch
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(super) struct Version<'a> {
    pub(super) epoch: Option<&'a str>,
    pub(super) upstream: &'a str,
    pub(super) revision: Option<&'a str>,
}

impl<'a> Version<'a> {
    pub(super) fn parse(version: &'a str) -> Result<Self> {
        let (epoch, rest) = version
            .split_once(':')
            .map_or((None, version), |(epoch, rest)| (Some(epoch), rest));
        ensure!(
            epoch
                .is_none_or(|epoch| !epoch.is_empty() && epoch.bytes().all(|c| c.is_ascii_digit())),
            "invalid Debian version epoch {version:?}"
        );
        let (upstream, revision) = rest
            .rsplit_once('-')
            .map_or((rest, None), |(upstream, revision)| {
                (upstream, Some(revision))
            });
        ensure!(
            upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && upstream
                    .bytes()
                    .all(|byte| { byte.is_ascii_alphanumeric() || b".+-:~".contains(&byte) })
                && revision.is_none_or(|revision| {
                    !revision.is_empty()
                        && revision
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".+~".contains(&byte))
                }),
            "invalid Debian version {version:?}"
        );
        Ok(Self {
            epoch,
            upstream,
            revision,
        })
    }

    fn cmp(self, other: Self) -> Ordering {
        compare_digits(
            self.epoch.unwrap_or_default(),
            other.epoch.unwrap_or_default(),
        )
        .then_with(|| compare_part(self.upstream, other.upstream))
        .then_with(|| compare_part(self.revision.unwrap_or("0"), other.revision.unwrap_or("0")))
    }
}

fn compare_digits(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_part(left: &str, right: &str) -> Ordering {
    let mut left = left.as_bytes();
    let mut right = right.as_bytes();
    while !left.is_empty() || !right.is_empty() {
        // dpkg orders tilde before even end of string, then ASCII letters,
        // then all other punctuation; digit runs are compared as numbers.
        let order = |byte: Option<u8>| match byte {
            Some(b'~') => -1,
            None | Some(b'0'..=b'9') => 0,
            Some(byte) if byte.is_ascii_alphabetic() => i16::from(byte),
            Some(byte) => i16::from(byte) + 256,
        };
        while left.first().is_some_and(|byte| !byte.is_ascii_digit())
            || right.first().is_some_and(|byte| !byte.is_ascii_digit())
        {
            let cmp = order(left.first().copied()).cmp(&order(right.first().copied()));
            if !cmp.is_eq() {
                return cmp;
            }
            left = &left[1..];
            right = &right[1..];
        }
        let left_digits = left.iter().take_while(|byte| byte.is_ascii_digit()).count();
        let right_digits = right
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let (left_run, left_rest) = left.split_at(left_digits);
        let (right_run, right_rest) = right.split_at(right_digits);
        let trim = |run: &[u8]| run.iter().take_while(|&&byte| byte == b'0').count();
        let left_run = &left_run[trim(left_run)..];
        let right_run = &right_run[trim(right_run)..];
        let cmp = left_run
            .len()
            .cmp(&right_run.len())
            .then_with(|| left_run.cmp(right_run));
        if !cmp.is_eq() {
            return cmp;
        }
        left = left_rest;
        right = right_rest;
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_version_constraints_order_epochs_tildes_and_numeric_runs() -> Result<()> {
        for (relation, provided, expected) in [
            ("lib-test (>= 1:9)", "2:1~rc1", true),
            ("lib-test (>= 2:1)", "2:1~rc1", false),
            ("lib-test (>> 1.9-2)", "1.10-01", true),
            ("lib-test (= 1.0)", "0:1.00-0", true),
            ("lib-test (<< 1.2+a)", "1.2a", true),
        ] {
            assert_eq!(
                Relation::parse(relation)?.accepts(Some(provided))?,
                expected,
                "{relation} against {provided}"
            );
        }
        assert!(!Relation::parse("lib-test (>= 1)")?.accepts(None)?);
        Ok(())
    }
}
