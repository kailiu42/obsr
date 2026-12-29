//! Live acceptance against the public source-service, browser and publishing interfaces.

pub(in crate::e2e) mod bff;
mod cli_basis;
mod clients;
mod policy;
mod rpm;
mod search;

const SEARCH: (&str, &[&str]) = ("p2.search", &["auth.token"]);
pub(super) const SEARCH_STEPS: &[(&str, &[&str])] = &[("auth.token", &[]), SEARCH];

pub(super) const STEPS: &[(&str, &[&str])] = &[
    ("auth.token", &[]),
    SEARCH,
    ("p2.bff", &["auth.token"]),
    ("p2.clients", &["auth.token"]),
    ("p2.policy", &["auth.token"]),
    ("p2.base-project", &["auth.token"]),
    ("base.upload", &["p2.base-project"]),
    ("base.ready", &["base.upload"]),
    ("p2.rpm", &["base.ready"]),
    ("p2.leap", &["base.ready"]),
];
