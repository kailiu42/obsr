//! Derive fetch requests from installed plans and publish only verified downloads.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    io::Read as _,
    path::Path,
};

use anyhow::{Context as _, Result};
use futures_util::{StreamExt as _, future::BoxFuture, stream::FuturesUnordered};
use obsr_db::{
    egress,
    source::scm::credentials::PgScmCredentials,
    yocto::{
        domains,
        downloads::{self, MAX_FAILURE_MESSAGE_BYTES, MAX_FAILURE_PN_BYTES, MAX_FETCH_FAILURES},
        plans,
        tasks::TaskLease,
    },
};
use obsr_model::{
    egress::EgressOrigin,
    scm::{CredentialScope, ScmUrl},
    types::Sha256,
    yocto::{
        LayerPath, YoctoDownloadRequirement, YoctoFetchOutput, YoctoFetchedDownload,
        YoctoPlanOutput,
    },
};
use obsr_storage_client::{
    ServiceToken,
    cache::{CacheClass, CacheCreation, CacheKey, CacheMetadata},
    worker::CacheError,
};
use obsr_yocto::plan::{PlanLimits, parse_installed_graph};
use ruzstd::decoding::StreamingDecoder;
use sqlx::PgPool;

use crate::{
    controller::Services,
    egress::{CredentialGrant, Observation},
    transfer::{FetchUploads, StagedDownload},
};

/// BitBake PNs with missing files. The empty key names the uninative archive.
pub(crate) type Manifest = BTreeMap<String, Vec<YoctoDownloadRequirement>>;

pub(crate) async fn prepare(
    s: &Services,
    context_id: i64,
    domain: i64,
) -> Result<Option<Manifest>> {
    let source = {
        let mut conn = s.pool.acquire().await?;
        plans::fetch_source(&mut conn, context_id).await?
    };
    let Some(source) = source else {
        return Ok(None);
    };
    let digest = source.blob_sha256;
    let key = CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))?;
    let mut compressed = Vec::new();
    let limits = PlanLimits::default();
    let max_bytes = limits.max_bytes as u64;
    s.cache
        .read_internal(
            &key,
            Some(&digest),
            &s.internal_credential,
            max_bytes + (1 << 20),
            &mut compressed,
        )
        .await?;
    let plan = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut json = Vec::new();
        StreamingDecoder::new_with_max_window_size(compressed.as_slice(), max_bytes)?
            .take(max_bytes + 1)
            .read_to_end(&mut json)?;
        Ok(parse_installed_graph(&json, &limits)?)
    })
    .await??;
    Ok(Some(
        missing_manifest(plan.output(), domain, |key| async move {
            Ok(s.cache.head_download(&key, &s.cache_credential).await?)
        })
        .await?,
    ))
}

async fn missing_manifest<F>(
    plan: &YoctoPlanOutput,
    domain: i64,
    head: impl Fn(CacheKey) -> F,
) -> Result<Manifest>
where
    F: Future<Output = Result<Option<CacheMetadata>>>,
{
    let entries = || {
        plan.units
            .iter()
            .filter(|unit| unit.skip_reason.is_none())
            .flat_map(|unit| {
                unit.downloads
                    .iter()
                    .map(move |download| (&unit.pn, download))
            })
    };
    let filenames: BTreeSet<_> = entries()
        .filter(|(_, item)| !requires_git_revision_check(item))
        .map(|(_, item)| &item.filename)
        .collect();
    let mut names = filenames.into_iter();
    let pending = |filename: &LayerPath| -> Result<_> {
        let key = CacheKey::new(domain, CacheClass::Download, filename.as_str())?;
        Ok(head(key))
    };
    let mut in_flight = FuturesUnordered::new();
    for filename in names.by_ref().take(16) {
        let response = pending(filename)?;
        in_flight.push(cache_digest(filename, response));
    }
    let mut present = BTreeMap::new();
    while let Some((filename, result)) = in_flight.next().await {
        if let Some(metadata) = result? {
            present.insert(filename, metadata.sha256);
        }
        if let Some(filename) = names.next() {
            let response = pending(filename)?;
            in_flight.push(cache_digest(filename, response));
        }
    }
    let mut manifest = Manifest::new();
    for (pn, item) in entries() {
        if !requires_git_revision_check(item)
            && present.get(&item.filename).is_some_and(|cached| {
                item.sha256
                    .as_ref()
                    .is_none_or(|expected| expected == cached)
            })
        {
            continue;
        }
        // The planner embeds uninative in each affected target's downloads;
        // fetch treats it as a single host-tool request instead of a recipe.
        let pn = if uninative(item) { "" } else { pn.as_str() };
        let downloads = manifest.entry(pn.to_owned()).or_default();
        if !downloads.contains(item) {
            downloads.push(item.clone());
        }
    }
    Ok(manifest)
}

// BitBake's full Git mirror has the same filename for every SRCREV. A
// name-only cache hit cannot override BitBake's missing-download report.
fn requires_git_revision_check(item: &YoctoDownloadRequirement) -> bool {
    item.sha256.is_none() && item.source_uri.starts_with("git://")
}

async fn cache_digest(
    path: &LayerPath,
    head: impl Future<Output = Result<Option<CacheMetadata>>>,
) -> (&LayerPath, Result<Option<CacheMetadata>>) {
    (path, head.await)
}

fn uninative(item: &YoctoDownloadRequirement) -> bool {
    item.filename
        .as_str()
        .strip_prefix("uninative/")
        .and_then(|path| path.split_once('/'))
        .is_some_and(|(checksum, archive)| {
            !archive.contains('/')
                && item
                    .sha256
                    .as_ref()
                    .is_some_and(|digest| digest.as_str() == checksum)
        })
}

pub(crate) struct SessionPolicy {
    pub(crate) tunnels: Vec<String>,
    pub(crate) credentials: Vec<CredentialGrant>,
    pub(crate) scopes: Vec<CredentialScope>,
}

pub(crate) async fn session_policy(pool: &PgPool, domain: i64) -> Result<SessionPolicy> {
    let mut conn = pool.acquire().await?;
    let name = domains::list(&mut conn)
        .await?
        .into_iter()
        .find(|item| item.domain.id == domain)
        .context("fetch domain no longer exists")?
        .domain
        .name;
    let tunnels = egress::list(&mut conn)
        .await?
        .into_iter()
        .map(|entry| https_origin(entry.origin.host(), entry.origin.port()))
        .collect();
    let (credentials, scopes) = PgScmCredentials
        .list(&mut conn)
        .await?
        .into_iter()
        .filter(|item| item.domain_grants.contains(&name))
        .map(|item| {
            let scope = item.credential.scope;
            (
                CredentialGrant {
                    name: item.credential.name,
                    origin: https_origin(scope.host(), scope.port()),
                    path_prefix: scope.path_prefix().to_owned(),
                },
                scope,
            )
        })
        .unzip();
    Ok(SessionPolicy {
        tunnels,
        credentials,
        scopes,
    })
}

fn https_origin(host: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{host}/")
    } else {
        format!("https://{host}:{port}/")
    }
}

#[derive(Default)]
pub(crate) struct Receipt {
    downloads: Vec<Verified>,
    failures: BTreeMap<String, String>,
}

struct Verified {
    filename: LayerPath,
    sha256: Sha256,
    size: i64,
    origin: EgressOrigin,
    private: bool,
}

pub(crate) async fn verify_and_upload(
    s: &Services,
    fetch_credential: &ServiceToken,
    domain: i64,
    manifest: &Manifest,
    uploads: FetchUploads,
    observations: &[Observation],
    scopes: &[CredentialScope],
) -> Result<Receipt> {
    let report: YoctoFetchOutput = serde_json::from_slice(&uploads.report)
        .map_err(|_| anyhow::anyhow!("invalid fetch report"))?;
    publish_report(
        domain,
        manifest,
        (report, &uploads.downloads),
        observations,
        scopes,
        &(&s.download_cache, fetch_credential),
        |(cache, token), key, metadata, path| {
            Box::pin(async move { cache.create_download(key, metadata, token, path).await })
        },
    )
    .await
}

async fn publish_report<U>(
    domain: i64,
    manifest: &Manifest,
    (report, staged_files): (YoctoFetchOutput, &HashMap<LayerPath, StagedDownload>),
    observations: &[Observation],
    scopes: &[CredentialScope],
    uploader: &U,
    mut upload: impl for<'a> FnMut(
        &'a U,
        &'a CacheKey,
        &'a CacheMetadata,
        &'a Path,
    ) -> BoxFuture<'a, Result<CacheCreation, CacheError>>,
) -> Result<Receipt> {
    let mut receipt = Receipt::default();
    for (pn, message) in report.failures {
        if manifest.contains_key(&pn) {
            record_failure(&mut receipt, &pn, &message);
        }
    }
    let mut reported = BTreeMap::new();
    for item in report.downloads {
        let filename = item.filename.clone();
        reported
            .entry(filename)
            .and_modify(|item| *item = None)
            .or_insert(Some(item));
    }
    let mut requested = BTreeMap::<_, Vec<_>>::new();
    for (pn, items) in manifest {
        for item in items {
            requested
                .entry(&item.filename)
                .or_default()
                .push((pn.as_str(), item));
        }
    }
    for (filename, entries) in requested {
        let staged = staged_files.get(filename);
        let checked = match (reported.remove(filename), staged) {
            (Some(Some(item)), Some(staged)) => verify_file(item, staged, observations, scopes)
                .map(|(verified, source)| (verified, source, staged)),
            (Some(Some(_)), None) => Err("reported file was not uploaded"),
            (Some(None), _) => Err("duplicate file in fetch report"),
            (None, _) => Err("file missing from fetch report"),
        };
        let (verified, source, staged) = match checked {
            Ok(value) => value,
            Err(message) => {
                for (pn, _) in entries {
                    record_failure(&mut receipt, pn, message);
                }
                continue;
            }
        };
        let eligible = matching_recipes(&mut receipt, entries, &source, &verified.sha256);
        if eligible.is_empty() {
            continue;
        }
        let key = CacheKey::new(domain, CacheClass::Download, filename.as_str())?;
        let metadata = CacheMetadata {
            sha256: verified.sha256,
            size: staged.size,
        };
        match upload(uploader, &key, &metadata, &staged.path).await {
            Ok(_) => receipt.downloads.push(Verified {
                sha256: metadata.sha256,
                ..verified
            }),
            Err(CacheError::Conflict) => {
                for (pn, requirement) in eligible {
                    let message = if requires_git_revision_check(requirement) {
                        "immutable Git mirror differs from the archive for the requested revision"
                    } else {
                        "download mirror contains different content"
                    };
                    record_failure(&mut receipt, pn, message);
                }
            }
            Err(error) => {
                tracing::warn!(domain, %error, "cachestore download publication failed");
                for (pn, _) in eligible {
                    record_failure(
                        &mut receipt,
                        pn,
                        "verified download could not be published to cachestore",
                    );
                }
            }
        }
    }
    Ok(receipt)
}

fn matching_recipes<'a, 'b>(
    receipt: &mut Receipt,
    mut entries: Vec<(&'a str, &'b YoctoDownloadRequirement)>,
    source: &str,
    sha256: &Sha256,
) -> Vec<(&'a str, &'b YoctoDownloadRequirement)> {
    entries.retain(|(pn, item)| {
        let failure = if item.source_uri != source {
            "reported source does not match plan"
        } else if item.sha256.as_ref().is_some_and(|hash| hash != sha256) {
            "download SHA-256 does not match plan"
        } else {
            return true;
        };
        record_failure(receipt, pn, failure);
        false
    });
    entries
}

fn verify_file(
    item: YoctoFetchedDownload,
    staged: &StagedDownload,
    observations: &[Observation],
    scopes: &[CredentialScope],
) -> Result<(Verified, String), &'static str> {
    if item.size != staged.size || item.sha256 != staged.sha256 {
        return Err("uploaded bytes do not match the fetch report");
    }
    let size = i64::try_from(staged.size).map_err(|_| "download size exceeds audit limit")?;
    let (origin, private) = evidence(&item.source_uri, observations, scopes)
        .ok_or("source origin was not observed by the egress proxy")?;
    Ok((
        Verified {
            filename: item.filename,
            sha256: item.sha256,
            size,
            origin,
            private,
        },
        item.source_uri,
    ))
}

fn evidence(
    declared: &str,
    observations: &[Observation],
    scopes: &[CredentialScope],
) -> Option<(EgressOrigin, bool)> {
    let base = declared.split(';').next()?;
    let (scheme, rest) = base.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let url = match scheme {
        "https" => url::Url::parse(base).ok()?,
        // Both rewrites keep an explicit authority port; absent one, HTTPS
        // selects 443 instead of the native HTTP or Git port.
        "http" | "git" => url::Url::parse(&format!("https://{rest}")).ok()?,
        "ssh" if authority.starts_with("git@") => {
            url::Url::parse(&format!("https://{}/{path}", &authority["git@".len()..])).ok()?
        }
        _ => return None,
    };
    let host = url.host_str()?;
    let port = url.port().unwrap_or(443);
    let mut observations = observations
        .iter()
        .filter(|seen| seen.host == host && seen.port == port)
        .peekable();
    observations.peek()?;
    let private = observations.any(|seen| seen.credentialed)
        && ScmUrl::parse(&format!("https://{host}:{port}{}", url.path()))
            .is_ok_and(|url| scopes.iter().any(|scope| scope.allows(&url)));
    Some((EgressOrigin::new(host.to_owned(), port).ok()?, private))
}

fn record_failure(receipt: &mut Receipt, pn: &str, message: &str) {
    let pn = if pn.is_empty() { "<uninative>" } else { pn };
    if receipt.failures.len() < MAX_FETCH_FAILURES
        && pn.len() <= MAX_FAILURE_PN_BYTES
        && !pn.contains('\0')
    {
        receipt
            .failures
            .entry(pn.to_owned())
            .or_insert_with(|| failure_message(message));
    }
}

pub(crate) fn failure_message(message: &str) -> String {
    let mut bounded = String::new();
    for word in message.split_whitespace() {
        // Do not let log control sequences or a concatenated second URL
        // obscure the boundary of the address being redacted.
        if word.chars().any(char::is_control) || word.matches("://").count() > 1 {
            continue;
        }
        if !bounded.is_empty() && bounded.len() < MAX_FAILURE_MESSAGE_BYTES {
            bounded.push(' ');
        }
        let (prefix, word) = word.split_once("://").map_or(("", word), |(scheme, rest)| {
            let rest = rest.split(['?', '#']).next().unwrap_or_default();
            let authority_end = rest.find('/').unwrap_or(rest.len());
            let redact_from = rest[..authority_end].rfind('@').map_or(0, |at| at + 1);
            (&word[..scheme.len() + 3], &rest[redact_from..])
        });
        for ch in prefix.chars().chain(word.chars()) {
            if bounded.len() + ch.len_utf8() > MAX_FAILURE_MESSAGE_BYTES {
                return bounded;
            }
            bounded.push(ch);
        }
    }
    bounded
}

pub(crate) async fn complete(
    pool: &PgPool,
    lease: TaskLease,
    domain: i64,
    receipt: &Receipt,
) -> Result<()> {
    let verified: Vec<_> = receipt
        .downloads
        .iter()
        .map(|download| downloads::VerifiedDownload {
            filename: &download.filename,
            sha256: &download.sha256,
            size: download.size,
            origin: &download.origin,
            private: download.private,
        })
        .collect();
    let mut tx = pool.begin().await?;
    downloads::complete_fetch(&mut tx, lease, domain, &verified, &receipt.failures).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, future};

    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn cache_heads_are_deduplicated_and_uninative_is_requested_separately() -> Result<()> {
        let shared = json!({
            "filename": "cached.tar", "source_uri": "https://cdn.example/cached.tar",
            "sha256": "a".repeat(64),
        });
        let wrong_cached = json!({
            "filename": "cached.tar", "source_uri": "https://cdn.example/cached.tar",
            "sha256": "b".repeat(64),
        });
        let native = json!({
            "filename": format!("uninative/{}/loader.tar", "c".repeat(64)),
            "source_uri": "https://cdn.example/loader.tar",
            "sha256": "c".repeat(64),
        });
        let missing = json!({
            "filename": "missing.tar", "source_uri": "https://cdn.example/missing.tar",
        });
        let git = json!({
            "filename": "git2_git.example.project.tar.gz",
            "source_uri": "git://git.example/project;branch=main",
        });
        let skipped = json!({
            "filename": "skipped.tar", "source_uri": "https://cdn.example/skipped.tar",
        });
        let unit = |pn: &str, downloads, skip_reason| {
            json!({
                "unit": pn, "pn": pn, "kind": "recipe", "layer": "Layer",
                "recipe_path": "a.bb", "signature": "a".repeat(64),
                "downloads": downloads, "skip_reason": skip_reason,
            })
        };
        let plan = serde_json::from_value(json!({
            "schema_version": 1,
            "units": [
                unit("one", vec![&shared, &native, &missing], None),
                unit("two", vec![&wrong_cached, &native, &git], None),
                unit("three", vec![&skipped],
                    Some(json!({"kind":"excluded", "details":"disabled"}))),
            ],
        }))?;
        let heads = RefCell::new(BTreeSet::new());
        let cached = CacheMetadata {
            sha256: "a".repeat(64).parse()?,
            size: 128,
        };
        let manifest = missing_manifest(&plan, 12, |key| {
            assert_eq!(key.domain(), 12);
            assert!(heads.borrow_mut().insert(key.path().as_str().to_owned()));
            future::ready(Ok(matches!(
                key.path().as_str(),
                "cached.tar" | "git2_git.example.project.tar.gz"
            )
            .then(|| cached.clone())))
        })
        .await?;
        assert_eq!(heads.into_inner().len(), 3);
        assert_eq!(
            serde_json::to_value(manifest)?,
            json!({"": [native], "one": [missing], "two": [wrong_cached, git]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_publication_error_keeps_prior_audit_and_still_publishes_later_files() -> Result<()> {
        use obsr_model::yocto::YoctoSchemaVersion;
        use obsr_storage_client::worker::DataPlaneError;

        let mut manifest = Manifest::new();
        let mut staged = HashMap::new();
        let mut files = Vec::new();
        let sha256: Sha256 = "a".repeat(64).parse()?;
        for pn in ["first", "git", "middle", "third"] {
            let filename: LayerPath = format!("{pn}.tar.gz").parse()?;
            let source_uri = if pn == "git" {
                "git://cdn.example/project"
            } else {
                "https://cdn.example/source"
            }
            .to_owned();
            manifest.insert(
                pn.to_owned(),
                vec![YoctoDownloadRequirement {
                    filename: filename.clone(),
                    source_uri: source_uri.clone(),
                    sha256: (pn != "git").then(|| sha256.clone()),
                }],
            );
            staged.insert(
                filename.clone(),
                StagedDownload {
                    path: filename.as_str().into(),
                    sha256: sha256.clone(),
                    size: 1,
                },
            );
            files.push(YoctoFetchedDownload {
                filename,
                source_uri,
                sha256: sha256.clone(),
                size: 1,
            });
        }
        let report = YoctoFetchOutput {
            schema_version: YoctoSchemaVersion::V1,
            downloads: files,
            failures: BTreeMap::new(),
        };
        let receipt = publish_report(
            2,
            &manifest,
            (report, &staged),
            &[Observation {
                host: "cdn.example".into(),
                port: 443,
                credentialed: false,
            }],
            &[],
            &(),
            |_, key, _, _| {
                Box::pin(future::ready(match key.path().as_str() {
                    "middle.tar.gz" => Err(DataPlaneError::Protocol.into()),
                    "git.tar.gz" => Err(CacheError::Conflict),
                    _ => Ok(CacheCreation::Created),
                }))
            },
        )
        .await?;
        assert_eq!(
            receipt
                .downloads
                .iter()
                .map(|item| item.filename.as_str())
                .collect::<Vec<_>>(),
            ["first.tar.gz", "third.tar.gz"]
        );
        assert_eq!(
            receipt.failures,
            BTreeMap::from([
                (
                    "git".into(),
                    "immutable Git mirror differs from the archive for the requested revision"
                        .into()
                ),
                (
                    "middle".into(),
                    "verified download could not be published to cachestore".into()
                ),
            ])
        );
        Ok(())
    }

    #[test]
    fn audit_uses_observed_https_authority_and_boundary_matched_private_scope() -> Result<()> {
        let scopes = [CredentialScope::new("git.example", 443, "/team")?];
        let observations = [
            Observation {
                host: "git.example".into(),
                port: 443,
                credentialed: true,
            },
            Observation {
                host: "cdn.example".into(),
                port: 8443,
                credentialed: false,
            },
        ];
        let (origin, private) = evidence(
            "git://git.example/team/project.git;branch=main",
            &observations,
            &scopes,
        )
        .context("Git over HTTPS was observed")?;
        assert_eq!(
            (origin.host(), origin.port(), private),
            ("git.example", 443, true)
        );
        assert!(matches!(
            evidence("http://git.example/teamwork/file", &observations, &scopes),
            Some((_, false))
        ));
        for scheme in ["https", "http", "git"] {
            let source = format!("{scheme}://cdn.example:8443/file");
            assert!(matches!(
                evidence(&source, &observations, &scopes),
                Some((_, false))
            ));
        }
        assert!(evidence("https://cdn.example/file", &observations, &scopes).is_none());
        assert!(evidence("https://other.example/file", &observations, &scopes).is_none());
        let anonymous = [Observation {
            host: "git.example".into(),
            port: 443,
            credentialed: false,
        }];
        assert!(matches!(
            evidence("https://git.example/team/file", &anonymous, &scopes),
            Some((_, false))
        ));
        Ok(())
    }

    #[test]
    fn one_path_cannot_satisfy_recipes_requesting_different_sources_or_hashes() -> Result<()> {
        let source = "https://git.example/team/source.tar";
        let sha256: Sha256 = "a".repeat(64).parse()?;
        let requested = YoctoDownloadRequirement {
            filename: "source.tar".parse()?,
            source_uri: source.to_owned(),
            sha256: Some(sha256.clone()),
        };
        let other_source = YoctoDownloadRequirement {
            source_uri: "https://other.example/source.tar".to_owned(),
            ..requested.clone()
        };
        let other_hash = YoctoDownloadRequirement {
            sha256: Some("b".repeat(64).parse()?),
            ..requested.clone()
        };
        let mut receipt = Receipt::default();
        let eligible = matching_recipes(
            &mut receipt,
            vec![
                ("good", &requested),
                ("wrong-source", &other_source),
                ("wrong-hash", &other_hash),
            ],
            source,
            &sha256,
        );
        assert_eq!(eligible, [("good", &requested)]);
        assert_eq!(
            receipt.failures["wrong-source"],
            "reported source does not match plan"
        );
        assert_eq!(
            receipt.failures["wrong-hash"],
            "download SHA-256 does not match plan"
        );
        Ok(())
    }

    #[test]
    fn only_the_controller_staged_size_and_digest_can_be_audited() -> Result<()> {
        let report = YoctoFetchedDownload {
            filename: "source.tar".parse()?,
            sha256: "a".repeat(64).parse()?,
            size: 12,
            source_uri: "https://cdn.example/source.tar".into(),
        };
        let mut staged = StagedDownload {
            path: "unused".into(),
            sha256: "b".repeat(64).parse()?,
            size: 12,
        };
        let observed = [Observation {
            host: "cdn.example".into(),
            port: 443,
            credentialed: false,
        }];
        assert_eq!(
            verify_file(report.clone(), &staged, &observed, &[]).err(),
            Some("uploaded bytes do not match the fetch report")
        );
        staged.sha256 = report.sha256.clone();
        assert_eq!(
            verify_file(report.clone(), &staged, &[], &[]).err(),
            Some("source origin was not observed by the egress proxy")
        );
        let (verified, _) =
            verify_file(report, &staged, &observed, &[]).map_err(anyhow::Error::msg)?;
        assert_eq!(verified.sha256, staged.sha256);
        assert_eq!((verified.size, verified.private), (12, false));
        Ok(())
    }

    #[test]
    fn failure_receipt_redacts_credentials_and_query_before_bounding_utf8() {
        let mut receipt = Receipt::default();
        let tail = "界".repeat(MAX_FAILURE_MESSAGE_BYTES);
        record_failure(
            &mut receipt,
            "",
            &format!("failed 'https://user:password@cdn.example/loader?token=secret' \0 {tail}"),
        );
        let message = &receipt.failures["<uninative>"];
        assert!(message.starts_with("failed 'https://cdn.example/loader "));
        assert!(message.ends_with('界'));
        assert!(message.len() <= MAX_FAILURE_MESSAGE_BYTES);
        assert!(message.len() > MAX_FAILURE_MESSAGE_BYTES - '界'.len_utf8());
        assert!(!message.contains("password"));
        assert!(!message.contains("secret"));
        assert!(!message.contains('\0'));
    }
}
