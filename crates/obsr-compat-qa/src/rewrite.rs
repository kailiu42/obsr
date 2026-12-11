//! Non-secret literals that are normalized across compatibility targets.

use std::cmp::Reverse;
use std::collections::BTreeMap;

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
            kind: Kind::Login(name),
        }));
        // The stable sort keeps the lexicographically first identity for a duplicate login.
        rules.sort_by_key(|rule| (Reverse(rule.literal.len()), rule.literal));
        rules.dedup_by(|a, b| {
            a.literal == b.literal && matches!((a.kind, b.kind), (Kind::Login(_), Kind::Login(_)))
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

#[derive(Clone, Copy)]
enum Kind<'a> {
    BaseUrl,
    Login(&'a str),
}

struct Rule<'a> {
    literal: &'a str,
    kind: Kind<'a>,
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
        match self.kind {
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

    pub(crate) fn apply(&self, value: &mut String) {
        let mut cursor = 0;
        let mut output = String::new();
        while let Some((start, rule)) = self
            .0
            .iter()
            .filter_map(|rule| rule.next_match(value, cursor).map(|start| (start, rule)))
            .min_by_key(|(start, _)| *start)
        {
            output.push_str(&value[cursor..start]);
            rule.push_placeholder(&mut output);
            cursor = start + rule.literal.len();
        }
        if cursor != 0 {
            output.push_str(&value[cursor..]);
            *value = output;
        }
    }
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
            rules.apply(&mut value);
            assert_eq!(value, expected, "{input:?}");
        }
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
