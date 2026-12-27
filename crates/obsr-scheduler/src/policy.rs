//! Repository-wide publication checkpoints and package signing policy.

use std::collections::{BTreeMap, btree_map::Entry};
use std::fmt::Write as _;

use anyhow::{Result, bail, ensure};
use bstr::BString;
use obsr_buildrecipe::prjconf::{BuildConfig, RepositoryFormat};
use obsr_db::build::scheduling::{SchedulingTarget, load_package_publication_flags};
use obsr_db::sign::{PgSigningKeys, PublicSigningKey, SigningKeyRepository};
use obsr_db::source::{
    meta::{FlagSpec, RepositoryPathKind},
    prjconf::{PgProjectConfigs, ProjectConfigRepository},
    projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository},
};
use obsr_model::types::{Arch, FlagKind, FlagState, PackageName, ProjectName, RepoName};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::{core::flags, sources::Prepared};

const VERSION: u32 = 1;

/// Only the key identity and validity data leave the scheduler in a checkpoint.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct KeyPolicy {
    created_at_us: i64,
    expires_at_us: Option<i64>,
    fingerprint: String,
    id: i64,
    valid: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ResolvedKey {
    pub(crate) owner: Option<i64>,
    policy: KeyPolicy,
}

fn micros(time: OffsetDateTime) -> i64 {
    time.unix_timestamp() * 1_000_000 + i64::from(time.microsecond())
}

impl ResolvedKey {
    fn at(mut key: PublicSigningKey, now: OffsetDateTime) -> Self {
        key.fingerprint.make_ascii_lowercase();
        Self {
            owner: key.project_id,
            policy: KeyPolicy {
                created_at_us: micros(key.created_at),
                expires_at_us: key.expires_at.map(micros),
                fingerprint: key.fingerprint,
                id: key.id,
                valid: key.expires_at.is_none_or(|expiry| now < expiry),
            },
        }
    }

    pub(crate) async fn read(
        conn: &mut PgConnection,
        project: &ProjectName,
    ) -> Result<Option<Self>> {
        let Some(key) = PgSigningKeys.resolve(conn, project).await? else {
            return Ok(None);
        };
        Ok(Some(Self::at(key, crate::clock(conn).await?)))
    }

    pub(crate) fn usable_policy(&self) -> Option<&KeyPolicy> {
        self.policy.valid.then_some(&self.policy)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageSigning {
    Off,
    Required,
    MissingKey(&'static str),
}

pub(crate) fn package_signing(
    format: RepositoryFormat,
    key: Option<&ResolvedKey>,
) -> PackageSigning {
    signing(format, key.map(|key| key.policy.valid))
}

fn signing(format: RepositoryFormat, key_valid: Option<bool>) -> PackageSigning {
    match (format, key_valid) {
        // Preserve RPM's existing policy: an expired configured key still
        // requires signing. The signer, not the scheduler, rejects it.
        (RepositoryFormat::Rpm, Some(_))
        | (RepositoryFormat::Arch | RepositoryFormat::Apk, Some(true)) => PackageSigning::Required,
        (RepositoryFormat::Arch, None | Some(false)) => {
            PackageSigning::MissingKey("Arch package signing requires an active, unexpired key")
        }
        (RepositoryFormat::Apk, None | Some(false)) => {
            PackageSigning::MissingKey("APK package signing requires an active, unexpired key")
        }
        (RepositoryFormat::Rpm | RepositoryFormat::Debian, _) => PackageSigning::Off,
    }
}

#[derive(Serialize)]
struct Format {
    binary: &'static str,
    recipe: &'static str,
    repository: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct PackageVisibility {
    publish: bool,
    sourceaccess: bool,
}

#[derive(Serialize)]
struct Architecture<'a> {
    access: bool,
    assetsurl: &'a [BString],
    binarydownload: bool,
    packages: BTreeMap<&'a PackageName, PackageVisibility>,
    patterntype: &'a [BString],
    publish: bool,
    publishfilter: &'a [BString],
    publishflags: &'a [BString],
    registryurl: &'a [BString],
    repotype: &'a [BString],
    repourl: &'a [BString],
    sourceaccess: bool,
}

impl<'a> Architecture<'a> {
    fn effective(
        config: &'a BuildConfig,
        arch: &Arch,
        repository: &RepoName,
        rules: &[FlagSpec],
        packages: &'a BTreeMap<PackageName, Vec<FlagSpec>>,
    ) -> Self {
        let publish = flags::enabled(
            rules,
            FlagKind::Publish,
            repository,
            arch,
            FlagState::Enable,
        );
        let sourceaccess = !disabled(rules, FlagKind::SourceAccess);
        let inherited = PackageVisibility {
            publish,
            sourceaccess,
        };
        let packages = packages
            .iter()
            .filter_map(|(package, rules)| {
                let visibility = PackageVisibility {
                    publish: flags::enabled(
                        rules,
                        FlagKind::Publish,
                        repository,
                        arch,
                        flags::state(publish),
                    ),
                    sourceaccess: sourceaccess && !disabled(rules, FlagKind::SourceAccess),
                };
                (visibility != inherited).then_some((package, visibility))
            })
            .collect();
        Self {
            access: !disabled(rules, FlagKind::Access),
            assetsurl: &config.assetsurl,
            binarydownload: flags::enabled(
                rules,
                FlagKind::BinaryDownload,
                repository,
                arch,
                FlagState::Enable,
            ),
            packages,
            patterntype: &config.patterntype,
            publish,
            publishfilter: &config.publishfilter,
            publishflags: &config.publishflags,
            registryurl: &config.registryurl,
            repotype: &config.repotype,
            repourl: &config.repourl,
            sourceaccess,
        }
    }
}

fn disabled(rules: &[FlagSpec], kind: FlagKind) -> bool {
    rules
        .iter()
        .any(|rule| rule.kind == kind && rule.state == FlagState::Disable)
}

#[cfg(kani)]
#[kani::proof]
fn format_controls_package_signing_without_a_fail_open_arch_path() {
    let key_valid = kani::any::<bool>().then(kani::any::<bool>);
    assert_eq!(
        signing(RepositoryFormat::Debian, key_valid),
        PackageSigning::Off
    );
    let format = if kani::any() {
        RepositoryFormat::Arch
    } else {
        RepositoryFormat::Apk
    };
    let signing_policy = signing(format, key_valid);
    assert_eq!(
        signing_policy == PackageSigning::Required,
        key_valid == Some(true)
    );
    assert_eq!(
        matches!(signing_policy, PackageSigning::MissingKey(_)),
        key_valid != Some(true)
    );
    assert_eq!(
        signing(RepositoryFormat::Rpm, key_valid) == PackageSigning::Required,
        key_valid.is_some()
    );
}

#[derive(Serialize)]
struct Policy<'a> {
    architectures: BTreeMap<&'a Arch, Architecture<'a>>,
    format: Format,
    key: Option<&'a KeyPolicy>,
    title: &'a str,
    version: u32,
}

pub(crate) struct Snapshot {
    pub(crate) policy: Value,
    pub(crate) digest: String,
}

impl Policy<'_> {
    fn snapshot(&self) -> Result<Snapshot> {
        let mut policy = serde_json::to_value(self)?;
        let digest = canonical_digest(&mut policy)?;
        Ok(Snapshot { policy, digest })
    }
}

pub(crate) fn canonical_digest(policy: &mut Value) -> Result<String> {
    // Compact JSON with object keys sorted at every level and arrays in their
    // original order; the spelling used by PostgreSQL JSONB is not canonical.
    policy.sort_all_objects();
    let bytes = serde_json::to_vec(policy)?;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(digest, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(digest)
}

/// A checkpoint predating v1 has neither field; it cannot describe non-RPM content.
pub(crate) fn checkpoint(previous: &Value) -> Result<Option<(&Value, &str)>> {
    match (
        previous.get("publication_policy"),
        previous.get("policy_digest"),
    ) {
        (None, None) => Ok(None),
        (Some(policy), Some(digest)) => {
            ensure!(
                policy["version"].as_u64() == Some(u64::from(VERSION)),
                "unsupported publication policy version"
            );
            let digest = digest
                .as_str()
                .filter(|hex| {
                    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .ok_or_else(|| anyhow::anyhow!("invalid publication policy digest"))?;
            Ok(Some((policy, digest)))
        }
        _ => bail!("incomplete publication policy checkpoint"),
    }
}

pub(crate) async fn snapshot(
    conn: &mut PgConnection,
    format: RepositoryFormat,
    target: &SchedulingTarget,
    prepared: &Prepared,
    meta: &ProjectMetaSpec,
    key: Option<&ResolvedKey>,
) -> Result<Option<Snapshot>> {
    let rules = &meta.children.flags;
    let Some(packages) = load_package_publication_flags(conn, target.project_id).await? else {
        return Ok(None);
    };
    let architectures = prepared
        .other_configs
        .iter()
        .chain(std::iter::once((&target.target.arch, &prepared.config)))
        .map(|(arch, config)| {
            (
                arch,
                Architecture::effective(config, arch, &target.repository, rules, &packages),
            )
        })
        .collect();
    Policy {
        architectures,
        format: Format {
            binary: format.binary(),
            recipe: format.recipe(),
            repository: format.repository(),
        },
        key: key.map(|key| &key.policy),
        title: &meta.fields.title,
        version: VERSION,
    }
    .snapshot()
    .map(Some)
}

pub(crate) async fn live_inputs(
    conn: &mut PgConnection,
    path: &[SchedulingTarget],
    prepared: &Prepared,
) -> Result<Option<ProjectMetaSpec>> {
    let mut projects = BTreeMap::new();
    for repo in path {
        let meta = match projects.entry(repo.project_id) {
            Entry::Vacant(entry) => {
                let meta = match PgProjects.load_meta(conn, repo.project_id).await {
                    Ok(meta) => meta,
                    Err(ProjectError::NotFound) => return Ok(None),
                    Err(error) => return Err(error.into()),
                };
                let config = PgProjectConfigs.get(conn, repo.project_id, None).await?;
                if config
                    .as_ref()
                    .map(|revision| revision.content.as_str())
                    .filter(|text| !text.is_empty())
                    != prepared.configs[&repo.project_id].as_deref()
                {
                    return Ok(None);
                }
                entry.insert(meta)
            }
            Entry::Occupied(entry) => entry.into_mut(),
        };
        let Some(spec) = meta
            .children
            .repositories
            .iter()
            .find(|spec| spec.name == repo.repository)
        else {
            return Ok(None);
        };
        if !(spec.architectures.len() == repo.architectures.len()
            && spec
                .architectures
                .iter()
                .all(|arch| repo.architectures.contains(arch)))
            || [RepositoryPathKind::Path, RepositoryPathKind::HostSystem]
                .into_iter()
                .any(|kind| {
                    !spec
                        .paths
                        .iter()
                        .filter(|rule| rule.kind == kind)
                        .map(|rule| &rule.target)
                        .eq(repo
                            .paths
                            .iter()
                            .filter(|rule| rule.kind == kind)
                            .map(|rule| &rule.target))
                })
        {
            return Ok(None);
        }
    }
    Ok(projects.remove(&path[0].project_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_buildrecipe::prjconf::read_config;
    use proptest::prelude::*;
    use serde_json::json;

    const DEBIAN: Format = Format {
        binary: "deb",
        recipe: "dsc",
        repository: "debian",
    };

    #[test]
    fn apk_package_signing_fails_closed_without_an_active_key() {
        assert_eq!(
            signing(RepositoryFormat::Apk, Some(true)),
            PackageSigning::Required
        );
        for key_valid in [None, Some(false)] {
            assert_eq!(
                signing(RepositoryFormat::Apk, key_valid),
                PackageSigning::MissingKey("APK package signing requires an active, unexpired key")
            );
        }
    }

    #[test]
    fn v1_checkpoint_preserves_binary_directives_and_architecture_visibility() -> Result<()> {
        let x86 = "x86_64".parse()?;
        let arm: Arch = "aarch64".parse()?;
        let repo = "standard".parse()?;
        let mut x86_config = read_config(b"x86_64", b"Type: dsc\n");
        x86_config.publishfilter = vec![vec![255].into()];
        x86_config.repotype = vec![BString::from("debian:s")];
        let mut arm_config = read_config(b"aarch64", b"Type: dsc\n");
        arm_config.publishflags = vec![BString::from("b"), BString::from("a")];
        let packages = BTreeMap::from([(
            "private".parse()?,
            vec![FlagSpec {
                kind: FlagKind::SourceAccess,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            }],
        )]);
        let rules = [FlagSpec {
            kind: FlagKind::BinaryDownload,
            state: FlagState::Disable,
            repository: None,
            arch: Some(arm.clone()),
        }];
        let key = KeyPolicy {
            created_at_us: 1_000_000,
            expires_at_us: Some(2_000_000),
            fingerprint: "0123456789abcdef0123456789abcdef01234567".into(),
            id: 7,
            valid: true,
        };
        let snapshot = Policy {
            architectures: BTreeMap::from([
                (
                    &x86,
                    Architecture::effective(&x86_config, &x86, &repo, &rules, &packages),
                ),
                (
                    &arm,
                    Architecture::effective(&arm_config, &arm, &repo, &rules, &packages),
                ),
            ]),
            format: DEBIAN,
            key: Some(&key),
            title: "Packages",
            version: 1,
        }
        .snapshot()?;
        assert_eq!(
            serde_json::to_string(&snapshot.policy)?,
            include_str!("../tests/data/publication_policy_v1.json").trim(),
        );
        assert_eq!(
            snapshot.digest,
            "61c105a140a2e9c906936bf3c7dfc241141d80d19bbbff146a55d7102c2f6b6d",
        );
        Ok(())
    }

    #[test]
    fn unknown_or_partial_checkpoint_cannot_be_acknowledged_as_legacy_rpm() {
        let digest = "0".repeat(64);
        assert!(
            checkpoint(&json!({"published_generation": 7}))
                .unwrap()
                .is_none()
        );
        assert!(checkpoint(&json!({"policy_digest": digest})).is_err());
        assert!(
            checkpoint(&json!({
                "publication_policy": {"version": 2},
                "policy_digest": digest,
            }))
            .is_err(),
        );
    }

    #[test]
    fn package_publish_overrides_are_scoped_and_source_access_cannot_be_reopened() -> Result<()> {
        let x86: Arch = "x86_64".parse()?;
        let arm = "aarch64".parse()?;
        let repo: RepoName = "standard".parse()?;
        let other = "other".parse()?;
        let name: PackageName = "app".parse()?;
        let config = BuildConfig::default();
        let rules = [
            FlagSpec {
                kind: FlagKind::Publish,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            },
            FlagSpec {
                kind: FlagKind::SourceAccess,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            },
        ];
        let packages = BTreeMap::from([(
            name.clone(),
            vec![
                FlagSpec {
                    kind: FlagKind::Publish,
                    state: FlagState::Enable,
                    repository: Some(repo.clone()),
                    arch: Some(x86.clone()),
                },
                FlagSpec {
                    kind: FlagKind::SourceAccess,
                    state: FlagState::Enable,
                    repository: None,
                    arch: None,
                },
            ],
        )]);
        let matching = Architecture::effective(&config, &x86, &repo, &rules, &packages);
        assert_eq!(
            matching.packages.get(&name),
            Some(&PackageVisibility {
                publish: true,
                sourceaccess: false,
            })
        );
        for (arch, repository) in [(&arm, &repo), (&x86, &other)] {
            let inherited = Architecture::effective(&config, arch, repository, &rules, &packages);
            assert!(!inherited.publish);
            assert!(!inherited.sourceaccess);
            assert!(!inherited.packages.contains_key(&name));
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn digest_ignores_build_environment_but_respects_ordered_publish_filters(
            first in "[a-z]{1,10}",
            second in "[a-z]{1,10}",
            dependency in "[a-z]{1,10}",
        ) {
            prop_assume!(first != second);
            let arch = "x86_64".parse().expect("fixture arch");
            let repo = "standard".parse().expect("fixture repo");
            let packages = BTreeMap::new();
            let digest = |config: &BuildConfig| {
                Policy {
                    architectures: BTreeMap::from([(
                        &arch,
                        Architecture::effective(config, &arch, &repo, &[], &packages),
                    )]),
                    format: DEBIAN,
                    key: None,
                    title: "",
                    version: 1,
                }
                .snapshot()
                .expect("serializable policy")
                .digest
            };
            let mut config = read_config(b"x86_64", b"Type: dsc\n");
            config.publishfilter = vec![BString::from(first), BString::from(second)];
            let original = digest(&config);
            config.preinstall.push(BString::from(dependency));
            prop_assert_eq!(&digest(&config), &original);
            config.publishfilter.swap(0, 1);
            prop_assert_ne!(digest(&config), original);
        }
    }
}
