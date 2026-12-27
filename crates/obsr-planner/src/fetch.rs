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
        tasks::{self, LeasedTask, TaskLease},
    },
};
use obsr_model::{
    egress::EgressOrigin,
    scm::{CredentialScope, ScmUrl},
    types::Sha256,
    yocto::{
        LayerPath, PlannedDownload, YoctoDownloadRequirement, YoctoFetchOutput,
        YoctoFetchedDownload, YoctoPlanOutput,
    },
};
use obsr_storage_client::{
    ServiceToken,
    cache::{CacheClass, CacheKey, CacheMetadata},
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
type Manifest = BTreeMap<String, Vec<YoctoDownloadRequirement>>;

pub(crate) struct FetchPlan {
    pub(crate) manifest: Manifest,
    objects: BTreeMap<LayerPath, PlannedDownload>,
    suspect: BTreeSet<String>,
}

impl FetchPlan {
    fn failures(&self) -> Failures<'_> {
        let mut failures = Failures::default();
        for pn in &self.suspect {
            failures.record(
                pn,
                "SCM mirror object already exists but is requested again for this plan; it may lack required revisions and cannot be replaced",
            );
        }
        failures
    }

    pub(crate) fn receipt_without_downloads(&self) -> Receipt {
        Receipt {
            failures: self.failures().finish(),
            ..Receipt::default()
        }
    }
}

pub(crate) async fn prepare(
    s: &Services,
    claim: &LeasedTask,
    domain: i64,
) -> Result<Option<FetchPlan>> {
    let (source, refetch) = {
        let mut conn = s.pool.acquire().await?;
        let Some(source) = plans::fetch_source(&mut conn, claim.context_id).await? else {
            return Ok(None);
        };
        let refetch =
            tasks::fetch_succeeded_since_plan(&mut conn, source.plan_id, claim.lease.task_id)
                .await?;
        (source, refetch)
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
        missing_manifest(plan.output(), domain, refetch, |key| async move {
            Ok(s.cache.head_download(&key, &s.cache_credential).await?)
        })
        .await?,
    ))
}

async fn missing_manifest<F>(
    plan: &YoctoPlanOutput,
    domain: i64,
    refetch: bool,
    head: impl Fn(CacheKey) -> F,
) -> Result<FetchPlan>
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
    let mut objects = plan.download_objects()?;
    let mut names = objects.iter();
    let mut in_flight = FuturesUnordered::new();
    for (filename, object) in names.by_ref().take(16) {
        in_flight.push(cache_digest(
            filename,
            head(CacheKey::planned_download(domain, object)?),
        ));
    }
    let mut present = BTreeSet::new();
    while let Some((filename, result)) = in_flight.next().await {
        if result?.is_some_and(|metadata| {
            objects[filename]
                .sha256
                .as_ref()
                .is_none_or(|sha| sha == &metadata.sha256)
        }) {
            present.insert(filename.clone());
        }
        if let Some((filename, object)) = names.next() {
            in_flight.push(cache_digest(
                filename,
                head(CacheKey::planned_download(domain, object)?),
            ));
        }
    }
    drop(in_flight);
    let mut manifest = Manifest::new();
    let mut suspect = BTreeSet::new();
    for (pn, item) in entries() {
        if present.contains(&item.filename) {
            // HEAD proves existence, not that an immutable SCM mirror contains its revisions.
            if refetch
                && objects[&item.filename].object_path != item.filename
                && !suspect.contains(pn)
            {
                suspect.insert(pn.clone());
            }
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
    objects.retain(|name, _| !present.contains(name));
    Ok(FetchPlan {
        manifest,
        objects,
        suspect,
    })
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

#[derive(Default)]
struct Failures<'a> {
    retained: BTreeMap<String, String>,
    omitted: BTreeSet<&'a str>,
}

impl<'a> Failures<'a> {
    fn record(&mut self, pn: &'a str, message: &str) {
        let pn = if pn.is_empty() { "<uninative>" } else { pn };
        if pn.len() > MAX_FAILURE_PN_BYTES || pn.contains('\0') || self.retained.contains_key(pn) {
            return;
        }
        if self.retained.len() == MAX_FETCH_FAILURES {
            self.omitted.insert(pn);
        } else {
            self.retained
                .insert(pn.to_owned(), failure_message(message));
        }
    }

    fn finish(mut self) -> BTreeMap<String, String> {
        if !self.omitted.is_empty() {
            // Leave all slots available for real PNs until we know there is overflow.
            // The installed plan validates recipe names, so the marker cannot collide.
            self.retained.pop_last();
            self.retained.insert(
                "<truncated>".into(),
                format!("{} more recipe failures omitted", self.omitted.len() + 1),
            );
        }
        self.retained
    }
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
    plan: &FetchPlan,
    uploads: FetchUploads,
    observations: &[Observation],
    scopes: &[CredentialScope],
) -> Result<Receipt> {
    let report: YoctoFetchOutput = serde_json::from_slice(&uploads.report)
        .map_err(|_| anyhow::anyhow!("invalid fetch report"))?;
    publish_report(
        domain,
        plan,
        (report, &uploads.downloads),
        observations,
        scopes,
        &(s, fetch_credential),
        |(s, token), key, metadata, path, versioned| {
            Box::pin(async move {
                let result = s
                    .download_cache
                    .create_download(key, metadata, token, path)
                    .await;
                publication_result(result.map(|_| ()), versioned, || async {
                    Ok(s.cache
                        .head_download(key, &s.cache_credential)
                        .await?
                        .is_some())
                })
                .await
            })
        },
    )
    .await
}

#[derive(Debug, PartialEq, Eq)]
enum Publication {
    Audited,
    Existing,
}

async fn publication_result(
    result: Result<(), CacheError>,
    versioned: bool,
    head: impl AsyncFnOnce() -> Result<bool, CacheError>,
) -> Result<Publication, CacheError> {
    match result {
        Ok(()) => Ok(Publication::Audited),
        Err(CacheError::Conflict) if versioned && head().await? => Ok(Publication::Existing),
        Err(error) => Err(error),
    }
}

async fn publish_report<U>(
    domain: i64,
    plan: &FetchPlan,
    (report, staged_files): (YoctoFetchOutput, &HashMap<LayerPath, StagedDownload>),
    observations: &[Observation],
    scopes: &[CredentialScope],
    uploader: &U,
    mut upload: impl for<'a> FnMut(
        &'a U,
        &'a CacheKey,
        &'a CacheMetadata,
        &'a Path,
        bool,
    ) -> BoxFuture<'a, Result<Publication, CacheError>>,
) -> Result<Receipt> {
    let FetchPlan {
        manifest, objects, ..
    } = plan;
    let mut failures = plan.failures();
    let mut downloads = Vec::new();
    for (pn, message) in report.failures {
        if let Some((pn, _)) = manifest.get_key_value(pn.as_str()) {
            failures.record(pn, &message);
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
                    failures.record(pn, message);
                }
                continue;
            }
        };
        let object = &objects[filename];
        let versioned = object.object_path != *filename;
        // A versioned object represents all requirements for this filename,
        // not a subset. Ordinary files also honor the combined checksum.
        if (versioned && !scm_sources_match(&entries, &source))
            || object
                .sha256
                .as_ref()
                .is_some_and(|sha| sha != &verified.sha256)
        {
            let message = if versioned {
                "reported source does not match all SCM mirror requirements"
            } else {
                "download SHA-256 does not match plan"
            };
            for (pn, _) in entries {
                failures.record(pn, message);
            }
            continue;
        }
        let eligible = if versioned {
            entries
        } else {
            matching_recipes(&mut failures, entries, &source, &verified.sha256)
        };
        if eligible.is_empty() {
            continue;
        }
        let key = CacheKey::planned_download(domain, object)?;
        let metadata = CacheMetadata {
            sha256: verified.sha256,
            size: staged.size,
        };
        match upload(uploader, &key, &metadata, &staged.path, versioned).await {
            Ok(Publication::Audited) => downloads.push(Verified {
                filename: object.object_path.clone(),
                sha256: metadata.sha256,
                ..verified
            }),
            Ok(Publication::Existing) => {}
            Err(CacheError::Conflict) => {
                for (pn, _) in eligible {
                    failures.record(pn, "download mirror contains different content");
                }
            }
            Err(error) => {
                tracing::warn!(domain, %error, "cachestore download publication failed");
                for (pn, _) in eligible {
                    failures.record(pn, "verified download could not be published to cachestore");
                }
            }
        }
    }
    Ok(Receipt {
        downloads,
        failures: failures.finish(),
    })
}

fn scm_sources_match(entries: &[(&str, &YoctoDownloadRequirement)], reported: &str) -> bool {
    fn base(uri: &str) -> &str {
        uri.split_once(';').map_or(uri, |(base, _)| base)
    }
    entries.iter().any(|(_, item)| item.source_uri == reported)
        && entries
            .iter()
            .all(|(_, item)| base(&item.source_uri) == base(reported))
}

fn matching_recipes<'a, 'b>(
    failures: &mut Failures<'a>,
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
        failures.record(pn, failure);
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

    use serde_json::{Value, json};

    use super::*;

    fn unit(pn: &str, downloads: Vec<&Value>, skip_reason: Option<Value>) -> Value {
        json!({
            "unit": pn, "pn": pn, "kind": "recipe", "layer": "Layer",
            "recipe_path": "a.bb", "signature": "a".repeat(64),
            "downloads": downloads, "skip_reason": skip_reason,
        })
    }

    #[tokio::test]
    async fn cache_heads_are_deduplicated_and_uninative_is_requested_separately() -> Result<()> {
        let shared = json!({
            "filename": "cached.tar", "source_uri": "https://cdn.example/cached.tar",
            "sha256": "a".repeat(64),
        });
        let wrong_cached = json!({
            "filename": "wrong.tar", "source_uri": "https://cdn.example/wrong.tar",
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
        let skipped = json!({
            "filename": "skipped.tar", "source_uri": "https://cdn.example/skipped.tar",
        });
        let plan = serde_json::from_value(json!({
            "schema_version": 1,
            "units": [
                unit("one", vec![&shared, &native, &missing], None),
                unit("two", vec![&shared, &wrong_cached, &native], None),
                unit("three", vec![&skipped],
                    Some(json!({"kind":"excluded", "details":"disabled"}))),
            ],
        }))?;
        let heads = RefCell::new(BTreeSet::new());
        let cached = CacheMetadata {
            sha256: "a".repeat(64).parse()?,
            size: 128,
        };
        let result = missing_manifest(&plan, 12, true, |key| {
            assert_eq!(key.domain(), 12);
            assert!(heads.borrow_mut().insert(key.path().as_str().to_owned()));
            future::ready(Ok(matches!(
                key.path().as_str(),
                "cached.tar" | "wrong.tar"
            )
            .then(|| cached.clone())))
        })
        .await?;
        assert_eq!(heads.into_inner().len(), 4);
        assert!(result.receipt_without_downloads().failures.is_empty());
        assert_eq!(
            serde_json::to_value(result.manifest)?,
            json!({"": [native], "one": [missing], "two": [wrong_cached]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn newer_revision_publishes_a_new_object_without_replacing_the_old_one() -> Result<()> {
        use obsr_model::yocto::{YoctoSchemaVersion, download_mirror_path};

        let name: LayerPath = "git2_git.example.project.tar.gz".parse()?;
        let source_uri = "git://git.example/project;branch=main";
        let branch_uri = "git://git.example/project;branch=stable";
        let graph = |rev: &str| -> Result<YoctoPlanOutput> {
            let requirement = json!({
                "filename": name, "source_uri": source_uri,
                "revisions": [{"revision": rev.repeat(40), "branch": "main"}],
            });
            let shared = json!({
                "filename": name, "source_uri": branch_uri,
                "revisions": [{"revision": "c".repeat(40), "branch": "stable"}],
            });
            Ok(serde_json::from_value(json!({"schema_version":1,"units":[
                unit("main",vec![&requirement],None),
                unit("stable",vec![&shared],None),
            ]}))?)
        };
        let old = graph("a")?;
        let next = graph("b")?;
        let objects = RefCell::new(BTreeMap::new());
        let lookup = |key: CacheKey| future::ready(Ok(objects.borrow().get(key.path()).cloned()));
        let mut written = Vec::new();
        for (graph, content) in [(&old, "d"), (&next, "e")] {
            let planned = missing_manifest(graph, 9, false, lookup).await?;
            assert_eq!(planned.manifest.len(), 2);
            let sha256: Sha256 = content.repeat(64).parse()?;
            let staged = HashMap::from([(
                name.clone(),
                StagedDownload {
                    path: name.as_str().into(),
                    sha256: sha256.clone(),
                    size: 7,
                },
            )]);
            let report = YoctoFetchOutput {
                schema_version: YoctoSchemaVersion::V1,
                downloads: vec![YoctoFetchedDownload {
                    filename: name.clone(),
                    source_uri: source_uri.into(),
                    sha256: sha256.clone(),
                    size: 7,
                }],
                failures: BTreeMap::new(),
            };
            let receipt = publish_report(
                9,
                &planned,
                (report, &staged),
                &[Observation {
                    host: "git.example".into(),
                    port: 443,
                    credentialed: false,
                }],
                &[],
                &(),
                |_, key, metadata, path, versioned| {
                    assert!(versioned);
                    assert_eq!(path, Path::new(name.as_str()));
                    assert_eq!(download_mirror_path(key.path()).ok(), Some(name.as_str()));
                    assert!(
                        objects
                            .borrow_mut()
                            .insert(key.path().clone(), metadata.clone())
                            .is_none()
                    );
                    Box::pin(future::ready(Ok(Publication::Audited)))
                },
            )
            .await?;
            assert!(receipt.failures.is_empty());
            assert_eq!(receipt.downloads[0].sha256, sha256);
            written.push((receipt.downloads[0].filename.clone(), sha256));
        }
        assert_ne!(written[0].0, written[1].0);
        for (object, digest) in written {
            assert_eq!(objects.borrow()[&object].sha256, digest);
        }
        let first = missing_manifest(&old, 9, false, lookup).await?;
        assert!(first.manifest.is_empty());
        assert!(first.receipt_without_downloads().failures.is_empty());
        let repeat = missing_manifest(&next, 9, true, lookup).await?;
        assert!(repeat.manifest.is_empty());
        let failures = repeat.receipt_without_downloads().failures;
        assert_eq!(
            failures.keys().map(String::as_str).collect::<Vec<_>>(),
            ["main", "stable"]
        );
        assert!(
            failures
                .values()
                .all(|message| message.contains("may lack required revisions"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_a_confirmed_versioned_conflict_avoids_a_duplicate_audit() {
        let conflict = || Err(CacheError::Conflict);
        assert_eq!(
            publication_result(conflict(), true, async || Ok(true))
                .await
                .ok(),
            Some(Publication::Existing)
        );
        assert!(matches!(
            publication_result(conflict(), true, async || Ok(false)).await,
            Err(CacheError::Conflict)
        ));
        assert!(matches!(
            publication_result(conflict(), false, async || panic!(
                "ordinary conflict rechecked"
            ))
            .await,
            Err(CacheError::Conflict)
        ));
    }

    #[tokio::test]
    async fn a_publication_error_keeps_prior_audit_and_still_publishes_later_files() -> Result<()> {
        use obsr_model::yocto::YoctoSchemaVersion;
        use obsr_storage_client::worker::DataPlaneError;

        let mut manifest = Manifest::new();
        let mut staged = HashMap::new();
        let mut files = Vec::new();
        let sha256: Sha256 = "a".repeat(64).parse()?;
        let mut objects = BTreeMap::new();
        for pn in ["first", "conflict", "middle", "third"] {
            let filename: LayerPath = format!("{pn}.tar.gz").parse()?;
            let source_uri = "https://cdn.example/source".to_owned();
            objects.insert(
                filename.clone(),
                PlannedDownload {
                    object_path: filename.clone(),
                    sha256: Some(sha256.clone()),
                },
            );
            manifest.insert(
                pn.to_owned(),
                vec![YoctoDownloadRequirement {
                    filename: filename.clone(),
                    source_uri: source_uri.clone(),
                    sha256: Some(sha256.clone()),
                    revisions: Vec::new(),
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
            &FetchPlan {
                manifest,
                objects,
                suspect: BTreeSet::from(["cached-scm".into()]),
            },
            (report, &staged),
            &[Observation {
                host: "cdn.example".into(),
                port: 443,
                credentialed: false,
            }],
            &[],
            &(),
            |_, key, _, _, _| {
                Box::pin(future::ready(match key.path().as_str() {
                    "middle.tar.gz" => Err(DataPlaneError::Protocol.into()),
                    "conflict.tar.gz" => Err(CacheError::Conflict),
                    _ => Ok(Publication::Audited),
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
                    "cached-scm".into(),
                    "SCM mirror object already exists but is requested again for this plan; it may lack required revisions and cannot be replaced".into()
                ),
                (
                    "conflict".into(),
                    "download mirror contains different content".into()
                ),
                (
                    "middle".into(),
                    "verified download could not be published to cachestore".into()
                ),
            ])
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_receipt_truncates_only_distinct_overflow_at_completion_limit() -> Result<()> {
        use obsr_model::yocto::YoctoSchemaVersion;

        let requirements = ["one.tar", "two.tar"]
            .into_iter()
            .map(|filename| {
                Ok(YoctoDownloadRequirement {
                    filename: filename.parse()?,
                    source_uri: format!("https://cdn.example/{filename}"),
                    sha256: None,
                    revisions: Vec::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for (count, summary) in [
            (MAX_FETCH_FAILURES, None),
            (
                MAX_FETCH_FAILURES + 1,
                Some("2 more recipe failures omitted"),
            ),
            (5000, Some("905 more recipe failures omitted")),
        ] {
            let mut names: Vec<_> = (0..count)
                .map(|index| format!("recipe-{index:04}"))
                .collect();
            names[1] = format!("{:x<MAX_FAILURE_PN_BYTES$}", names[1]);
            let plan = FetchPlan {
                manifest: names
                    .iter()
                    .map(|pn| (pn.clone(), requirements.clone()))
                    .collect(),
                objects: BTreeMap::new(),
                suspect: BTreeSet::new(),
            };
            // In the overflow cases the first key is discovered later from the
            // missing files, while the last retained key must make room for the summary.
            let start = usize::from(summary.is_some());
            let mut reported: BTreeMap<_, _> = names[start..start + MAX_FETCH_FAILURES]
                .iter()
                .map(|pn| (pn.clone(), "reported failure".to_owned()))
                .collect();
            reported.insert(names[1].clone(), "x".repeat(MAX_FAILURE_MESSAGE_BYTES + 1));
            let report = YoctoFetchOutput {
                schema_version: YoctoSchemaVersion::V1,
                downloads: Vec::new(),
                failures: reported,
            };
            let receipt = publish_report(
                2,
                &plan,
                (report, &HashMap::new()),
                &[],
                &[],
                &(),
                |_, _, _, _, _| panic!("a missing file cannot be published"),
            )
            .await?;
            let failures = receipt.failures;
            assert_eq!(failures.len(), MAX_FETCH_FAILURES);
            assert_eq!(failures.get("<truncated>").map(String::as_str), summary);
            assert_eq!(names[1].len(), MAX_FAILURE_PN_BYTES);
            for (index, pn) in names.iter().enumerate() {
                let expected = match index {
                    1 => Some("x".repeat(MAX_FAILURE_MESSAGE_BYTES)),
                    index if summary.is_none() || (1..MAX_FETCH_FAILURES).contains(&index) => {
                        Some("reported failure".to_owned())
                    }
                    _ => None,
                };
                assert_eq!(failures.get(pn), expected.as_ref(), "{pn}");
            }
            assert!(failures.iter().all(|(pn, message)| {
                !pn.is_empty()
                    && pn.len() <= MAX_FAILURE_PN_BYTES
                    && message.len() <= MAX_FAILURE_MESSAGE_BYTES
                    && !pn.contains('\0')
                    && !message.contains('\0')
            }));
        }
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
            revisions: Vec::new(),
        };
        let other_source = YoctoDownloadRequirement {
            source_uri: "https://other.example/source.tar".to_owned(),
            ..requested.clone()
        };
        let other_hash = YoctoDownloadRequirement {
            sha256: Some("b".repeat(64).parse()?),
            ..requested.clone()
        };
        let mut failures = Failures::default();
        let eligible = matching_recipes(
            &mut failures,
            vec![
                ("good", &requested),
                ("wrong-source", &other_source),
                ("wrong-hash", &other_hash),
            ],
            source,
            &sha256,
        );
        assert_eq!(eligible, [("good", &requested)]);
        let failures = failures.finish();
        assert_eq!(
            failures["wrong-source"],
            "reported source does not match plan"
        );
        assert_eq!(
            failures["wrong-hash"],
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
        let mut failures = Failures::default();
        let tail = "界".repeat(MAX_FAILURE_MESSAGE_BYTES);
        failures.record(
            "",
            &format!("failed 'https://user:password@cdn.example/loader?token=secret' \0 {tail}"),
        );
        let failures = failures.finish();
        let message = &failures["<uninative>"];
        assert!(message.starts_with("failed 'https://cdn.example/loader "));
        assert!(message.ends_with('界'));
        assert!(message.len() <= MAX_FAILURE_MESSAGE_BYTES);
        assert!(message.len() > MAX_FAILURE_MESSAGE_BYTES - '界'.len_utf8());
        assert!(!message.contains("password"));
        assert!(!message.contains("secret"));
        assert!(!message.contains('\0'));
    }
}
