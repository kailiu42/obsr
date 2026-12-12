//! Non-secret literals that are normalized across compatibility targets.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::scenario;

/// Target-specific literals used by the XML normalizer and saved in recordings.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rewrites {
    pub(crate) base_url: Option<String>,
    pub(crate) logins: BTreeMap<String, String>,
}

impl Rewrites {
    pub(crate) fn validate(&self) -> Result<()> {
        if let Some(base_url) = &self.base_url {
            ensure!(
                !base_url.is_empty() && !base_url.chars().any(char::is_control),
                "invalid rewrite base URL"
            );
        }
        for (name, login) in &self.logins {
            ensure!(
                scenario::valid_component(name),
                "invalid rewrite identity name"
            );
            validate_login(login)
                .with_context(|| format!("invalid rewrite for identity {name:?}"))?;
        }
        Ok(())
    }

    /// Orders validated rules for matching and picks one identity per literal login.
    pub(crate) fn compile(&self) -> Rules<'_> {
        let mut rules =
            Vec::with_capacity(self.logins.len() + usize::from(self.base_url.is_some()));
        if let Some(literal) = self.base_url.as_deref() {
            rules.push(Rule {
                literal,
                kind: Kind::BaseUrl,
            });
        }
        rules.extend(self.logins.iter().map(|(name, login)| Rule {
            literal: login,
            kind: Kind::Login(Arc::from(name.as_str())),
        }));
        // The stable sort keeps the lexicographically first identity for a duplicate login.
        rules.sort_by_key(|rule| (Reverse(rule.literal.len()), rule.literal));
        rules.dedup_by(|a, b| {
            a.literal == b.literal && matches!((&a.kind, &b.kind), (Kind::Login(_), Kind::Login(_)))
        });
        Rules(rules)
    }
}

pub(crate) fn validate_login(login: &str) -> Result<()> {
    ensure!(
        !login.is_empty() && !login.contains(':') && !login.chars().any(char::is_control),
        "invalid login"
    );
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
    BaseUrl,
    Login(Arc<str>),
}

struct Rule<'a> {
    literal: &'a str,
    kind: Kind,
}

impl Rule<'_> {
    fn next_match(&self, value: &str, mut cursor: usize) -> Option<usize> {
        while let Some(offset) = value[cursor..].find(self.literal) {
            let start = cursor + offset;
            let end = start + self.literal.len();
            let right = value[end..].chars().next();
            let matches = match self.kind {
                Kind::BaseUrl => !right.is_some_and(is_url_continuation),
                Kind::Login(_) => {
                    !value[..start].chars().next_back().is_some_and(is_name_char)
                        && !right.is_some_and(is_name_char)
                }
            };
            if matches {
                return Some(start);
            }
            // A rejected match can overlap the next valid one.
            cursor = start + value[start..].chars().next()?.len_utf8();
        }
        None
    }

    fn push_placeholder(&self, output: &mut String) {
        match &self.kind {
            Kind::BaseUrl => output.push_str("{{base_url}}"),
            Kind::Login(name) => {
                output.push_str("{{login:");
                output.push_str(name);
                output.push_str("}}");
            }
        }
    }
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+')
}

fn is_url_continuation(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '%' | ':' | '@' | '+' | '-')
}

/// Rules ordered longest-first for candidates starting at the same offset.
pub(crate) struct Rules<'a>(Vec<Rule<'a>>);

impl Rules<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn apply(&self, value: &mut String) -> Option<Box<Origin>> {
        let mut cursor = 0;
        let mut output = String::new();
        let mut spans = Vec::new();
        while let Some((start, rule)) = self
            .0
            .iter()
            .filter_map(|rule| rule.next_match(value, cursor).map(|start| (start, rule)))
            .min_by_key(|(start, _)| *start)
        {
            output.push_str(&value[cursor..start]);
            rule.push_placeholder(&mut output);
            cursor = start + rule.literal.len();
            spans.push(Span {
                raw: start..cursor,
                key: rule.kind.clone(),
            });
        }
        if spans.is_empty() {
            return None;
        }
        output.push_str(&value[cursor..]);
        Some(Box::new(Origin {
            raw: std::mem::replace(value, output),
            spans,
        }))
    }
}

#[derive(Debug)]
struct Span {
    raw: Range<usize>,
    key: Kind,
}

/// Decoded XML value before substitution, retained only for paired comparison.
#[derive(Debug)]
pub(crate) struct Origin {
    raw: String,
    spans: Vec<Span>,
}

impl Origin {
    fn at(&self, pos: usize) -> Option<&Span> {
        let index = self
            .spans
            .binary_search_by_key(&pos, |s| s.raw.start)
            .ok()?;
        Some(&self.spans[index])
    }
}

pub(crate) fn equivalent(left: (&str, Option<&Origin>), right: (&str, Option<&Origin>)) -> bool {
    let (a, l) = left;
    let (b, r) = right;
    if a == b {
        return true;
    }
    match (l, r) {
        (None, None) => false,
        (Some(l), None) => l.raw == b,
        (None, Some(r)) => a == r.raw,
        (Some(l), Some(r)) => l.raw == r.raw || paired(l, r, 4 * (l.raw.len() + r.raw.len())),
    }
}

// A match can be ordinary prose even when both sides recognize a login.
// Try paired substitutions first, retaining the literal path for backtracking.
fn paired(left: &Origin, right: &Origin, mut budget: usize) -> bool {
    let mut pending = vec![(0, 0)];
    let mut visited = HashSet::new();
    while let Some((mut i, mut j)) = pending.pop() {
        while i < left.raw.len() && j < right.raw.len() {
            if budget == 0 {
                return false;
            }
            budget -= 1;
            let a = left.raw[i..].chars().next().expect("nonempty suffix");
            let literal = right.raw[j..].starts_with(a);
            if let Some(l) = left.at(i)
                && let Some(r) = right.at(j)
                && l.key == r.key
            {
                // Only paired starts can branch; literal runs need no visited entries.
                if !visited.insert((i, j)) {
                    break;
                }
                if literal {
                    pending.push((i + a.len_utf8(), j + a.len_utf8()));
                }
                i = l.raw.end;
                j = r.raw.end;
            } else if literal {
                i += a.len_utf8();
                j += a.len_utf8();
            } else {
                break;
            }
        }
        if i == left.raw.len() && j == right.raw.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rewrites<const N: usize>(logins: [(&str, &str); N]) -> Rewrites {
        Rewrites {
            logins: logins
                .into_iter()
                .map(|(name, login)| (name.to_owned(), login.to_owned()))
                .collect(),
            ..Rewrites::default()
        }
    }

    fn check(rules: &Rules<'_>, cases: &[(&str, &str)]) {
        for &(input, expected) in cases {
            let mut value = input.to_owned();
            let _ = rules.apply(&mut value);
            assert_eq!(value, expected, "{input:?}");
        }
    }

    #[test]
    fn comparison_pairs_only_matching_identities_and_preserves_literal_prose() {
        let mut left = rewrites([("admin", "Admin"), ("member", "Alice")]);
        let mut right = rewrites([("admin", "admin"), ("other", "Bob")]);
        left.base_url = Some("https://upstream".into());
        right.base_url = Some("https://local".into());
        let (left, right) = (left.compile(), right.compile());
        for (a, b, expected) in [
            ("admin rights", "admin rights", true),
            ("home:Admin", "home:admin", true),
            ("用户 Admin: admin rights", "用户 admin: admin rights", true),
            ("admin rights", "admin privileges", false),
            ("admin rights", "Admin rights", false),
            ("Alice: admin", "Bob: admin", false),
            ("https://upstream/admin", "https://local/admin", true),
        ] {
            let (mut x, mut y) = (a.to_owned(), b.to_owned());
            let l = left.apply(&mut x);
            let r = right.apply(&mut y);
            let x = (x.as_str(), l.as_deref());
            let y = (y.as_str(), r.as_deref());
            assert_eq!(equivalent(x, y), expected, "{a} vs {b}");
            assert_eq!(equivalent(y, x), expected, "{b} vs {a}");
        }
    }

    #[test]
    fn ambiguous_prefix_backtracks_and_exhausted_budget_fails_closed() {
        let left = rewrites([("member", "a"), ("admin", "Admin")]);
        let right = rewrites([("member", "a b"), ("admin", "admin")]);
        let l = left.compile().apply(&mut "a b Admin".to_owned()).unwrap();
        let r = right.compile().apply(&mut "a b admin".to_owned()).unwrap();
        assert!(paired(&l, &r, 64));
        assert!(!paired(&l, &r, 1));
    }

    #[test]
    fn login_rewrite_respects_obs_name_boundaries() {
        let config = rewrites([("admin", "Admin")]);
        check(
            &config.compile(),
            &[
                ("Admin", "{{login:admin}}"),
                ("home:Admin", "home:{{login:admin}}"),
                ("home:Admin:branches:x", "home:{{login:admin}}:branches:x"),
                ("/person/Admin", "/person/{{login:admin}}"),
                ("Admin Admin", "{{login:admin}} {{login:admin}}"),
                ("(Admin)", "({{login:admin}})"),
                ("x-Admin Admin", "x-Admin {{login:admin}}"),
                ("Administrator", "Administrator"),
                ("SysAdmin", "SysAdmin"),
                ("Admin-test", "Admin-test"),
                ("Admin.sub", "Admin.sub"),
                ("Admin_2", "Admin_2"),
                ("Admin+x", "Admin+x"),
                ("ÄAdmin", "ÄAdmin"),
                ("admin", "admin"),
            ],
        );
        let overlapping = rewrites([("admin", "a a")]);
        check(
            &overlapping.compile(),
            &[("x-a a a", "x-a {{login:admin}}")],
        );
    }

    #[test]
    fn base_url_rewrite_requires_right_boundary() {
        let mut config = rewrites([("admin", "Admin")]);
        config.base_url = Some("http://127.0.0.1:3000".to_owned());
        check(
            &config.compile(),
            &[
                (
                    "http://127.0.0.1:3000/person/Admin",
                    "{{base_url}}/person/{{login:admin}}",
                ),
                ("http://127.0.0.1:3000?x", "{{base_url}}?x"),
                ("http://127.0.0.1:3000", "{{base_url}}"),
                ("http://127.0.0.1:30001/x", "http://127.0.0.1:30001/x"),
            ],
        );
    }

    #[test]
    fn earliest_then_longest_rule_wins_and_duplicate_logins_are_deterministic() {
        let config = rewrites([
            ("root", "Admin"),
            ("other", "Admin-2"),
            ("admin", "Admin"),
            ("long", "Admin #"),
            ("synthetic", "login"),
        ]);
        check(
            &config.compile(),
            &[
                ("Admin-2 Admin", "{{login:other}} {{login:admin}}"),
                ("Admin Admin #", "{{login:admin}} {{login:long}}"),
            ],
        );
    }

    #[test]
    fn rewrites_reject_invalid_identities_and_logins() {
        for (name, login) in [
            ("admin", ""),
            ("admin", "a:b"),
            ("admin", "a\nb"),
            ("bad/name", "Admin"),
        ] {
            assert!(
                rewrites([(name, login)]).validate().is_err(),
                "{name:?}: {login:?}"
            );
        }
        for base_url in ["", "http://localhost\n"] {
            let config = Rewrites {
                base_url: Some(base_url.to_owned()),
                ..Rewrites::default()
            };
            assert!(config.validate().is_err(), "{base_url:?}");
        }
    }
}
