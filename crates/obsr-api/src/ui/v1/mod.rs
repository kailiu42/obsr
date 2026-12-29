pub(super) mod assignments;
pub(super) mod binaries;
pub(super) mod build_control;
pub(crate) mod commit;
pub(super) mod components;
pub(super) mod create;
pub(super) mod credentials;
pub(super) mod delete;
pub(super) mod domains;
pub(super) mod egress;
pub(super) mod flag_baseline;
pub(super) mod history;
pub(super) mod instance;
pub(super) mod keys;
pub(super) mod layers;
pub(super) mod logs;
pub(super) mod meta;
pub(super) mod package_diff;
pub(super) mod rebuild;
pub(super) mod resource_policy;
pub(super) mod resource_pools;
pub(super) mod resource_statistics;
pub(super) mod resources;
pub(super) mod results;
pub(super) mod scc_policy;
pub(super) mod scmsync;
pub(super) mod search;
pub(super) mod services;
pub(super) mod sources;
pub(super) mod yocto;
pub(super) mod yocto_builds;
pub(super) mod yocto_plans;

/// PostgreSQL text cannot represent a NUL, including one escaped on the wire.
fn optional_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    use serde::Deserialize;
    let value = Option::<String>::deserialize(deserializer)?;
    if value.as_deref().is_some_and(|s| s.contains('\0')) {
        return Err(serde::de::Error::custom("NUL is not allowed in text"));
    }
    Ok(value)
}
