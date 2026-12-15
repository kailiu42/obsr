//! Configured transfer scope and signing policy, checked again under settlement locks.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use obsr_model::types::{Arch, MultibuildName, ProjectName, Sha256, TransferKind};
use serde::{Deserialize, Serialize};
use sqlx::{PgTransaction, types::Json};

use super::{
    Conflict, InvalidInput, PgTransfers, Receipt, TransferError, TransferInput, TransferPlan,
    TransferTarget,
};
use crate::{
    advisory,
    build::Target,
    sign::{PgSigningKeys, SignedFormat},
    source::projects::PROJECT_NAME_LOCK,
};

/// Whether new destinations outside the plan would change the original request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSelection {
    /// All configured destinations for the selected inputs.
    All,
    /// Exact repository and architecture pairs selected by the caller.
    Explicit(Vec<Target>),
}

type Pair = (i64, Arch);
type Generations<'a> = BTreeMap<(i64, &'a str), i64>;

/// Database conditions observed in the caller's preflight snapshot.
///
/// This is independent of caller-owned permission facts. Keep the snapshot with
/// the plan unchanged until settlement; it does not authorize a transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenConditions {
    plan_digest: Sha256,
    selection: Scope,
    configuration: Configuration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Configuration {
    repositories: Vec<Repository>,
    edges: Edges,
    targets: Vec<FrozenTarget>,
    policies: BTreeMap<i64, Option<SigningPolicy>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Scope {
    All,
    Explicit(BTreeSet<Pair>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Edges {
    Release(BTreeSet<(i64, i64, Arch)>),
    Aggregate(Vec<AggregateEdge>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
struct AggregateEdge {
    repository_id: i64,
    arch: String,
    position: i32,
    source_repository_id: i64,
    source_arch: String,
    source_package: Option<String>,
    binaries: Vec<String>,
    no_sources: bool,
    no_updateinfo: bool,
    resign: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
struct Repository {
    id: i64,
    project_id: i64,
    project: String,
    name: String,
    first_arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenTarget {
    repository_id: i64,
    arch: Arch,
    producer: MultibuildName,
    signing_project: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SigningPolicy {
    digest: Sha256,
    fingerprint: String,
    expires_at_us: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Key {
    id: i64,
    project_id: Option<i64>,
    fingerprint: String,
    expires_at_us: Option<i64>,
}

impl FrozenConditions {
    /// Digest that must be recorded on the plan and the verified signed receipt.
    #[must_use]
    pub fn policy_digest(&self, target: &TransferTarget) -> Option<&Sha256> {
        self.signing(self.target(target)?)
            .map(|policy| &policy.digest)
    }

    pub(super) async fn check_plan(
        &self,
        tx: &mut PgTransaction<'_>,
        plan: &TransferPlan,
    ) -> Result<(), TransferError> {
        if plan_digest(tx, plan).await? != self.plan_digest {
            return Err(Conflict);
        }
        self.check_targets(plan, |target, digest| {
            target.policy_digest.as_ref() == digest
        })
    }

    fn check_targets(
        &self,
        plan: &TransferPlan,
        matches_digest: impl Fn(&TransferTarget, Option<&Sha256>) -> bool,
    ) -> Result<(), TransferError> {
        if self.configuration.targets.len() != plan.targets.len()
            || plan.targets.iter().any(|target| {
                self.target(target).is_none_or(|frozen| {
                    !matches_digest(target, self.signing(frozen).map(|policy| &policy.digest))
                })
            })
        {
            return Err(Conflict);
        }
        Ok(())
    }

    fn target(&self, target: &TransferTarget) -> Option<&FrozenTarget> {
        let index = self
            .configuration
            .targets
            .binary_search_by(|frozen| {
                (
                    frozen.repository_id,
                    frozen.arch.as_str(),
                    frozen.producer.as_str(),
                )
                    .cmp(&(
                        target.repository_id,
                        target.arch.as_str(),
                        target.producer.as_str(),
                    ))
            })
            .ok()?;
        Some(&self.configuration.targets[index])
    }

    fn signing(&self, target: &FrozenTarget) -> Option<&SigningPolicy> {
        self.configuration
            .policies
            .get(&target.signing_project?)?
            .as_ref()
    }
}

impl PgTransfers {
    /// Captures the configured target set and signing requirements in a caller-owned snapshot.
    ///
    /// Use the same repeatable read or serializable transaction for other
    /// preflight reads. No settlement locks are held during preflight. If the
    /// plan omits a signing digest, read the resolved one with
    /// [`FrozenConditions::policy_digest`] and fill it in before registration.
    ///
    /// # Errors
    ///
    /// Rejects an invalid selection or a plan inconsistent with the current
    /// configuration, and propagates database failures.
    pub async fn freeze(
        &self,
        tx: &mut PgTransaction<'_>,
        plan: &TransferPlan,
        selection: TargetSelection,
    ) -> Result<FrozenConditions, TransferError> {
        let isolation: String = sqlx::query_scalar("SHOW transaction_isolation")
            .fetch_one(&mut **tx)
            .await?;
        if !matches!(isolation.as_str(), "repeatable read" | "serializable") {
            return Err(InvalidInput);
        }
        let selection = match selection {
            TargetSelection::All => Scope::All,
            TargetSelection::Explicit(targets) => {
                let length = targets.len();
                let pairs: BTreeSet<_> = targets
                    .into_iter()
                    .map(|target| (target.repository_id, target.arch))
                    .collect();
                if pairs.len() != length {
                    return Err(InvalidInput);
                }
                Scope::Explicit(pairs)
            }
        };
        let configuration = read_conditions(tx, plan, &selection).await?;
        let frozen = FrozenConditions {
            plan_digest: plan_digest(tx, plan).await?,
            selection,
            configuration,
        };
        frozen.check_targets(plan, |target, digest| {
            target.policy_digest.is_none() || target.policy_digest.as_ref() == digest
        })?;
        check_signature_expiry(tx, &frozen).await?;
        Ok(frozen)
    }
}

/// Takes the project, package, target and signing locks before caller revalidation.
pub(super) async fn lock_and_check(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    frozen: &FrozenConditions,
) -> Result<(), TransferError> {
    frozen.check_plan(tx, plan).await?;
    let generations = generations(plan)?;
    let repositories = repository_ids(&generations, &frozen.configuration.edges);
    let mut packages: Vec<_> = plan
        .inputs
        .iter()
        .map(|input| input.package_id)
        .chain(plan.targets.iter().filter_map(|target| target.package_id))
        .chain([plan.source_package_id])
        .collect();
    packages.sort_unstable();
    packages.dedup();
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT p.name FROM projects p
         WHERE p.id IN (SELECT project_id FROM repositories WHERE id = ANY($1))
            OR p.id IN (SELECT project_id FROM packages WHERE id = ANY($2))",
    )
    .bind(&repositories)
    .bind(&packages)
    .fetch_all(&mut **tx)
    .await?;
    let names: Vec<_> = names
        .into_iter()
        .map(ProjectName::try_from)
        .collect::<Result<_, _>>()?;
    let scopes: Vec<_> = names
        .iter()
        .flat_map(|name| std::iter::once(name.as_str()).chain(name.parents()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Match the source writers' name-before-row protocol. Even a missing
    // ancestor must remain absent until the caller's permission check commits.
    for name in &scopes {
        let key = advisory::lock_key(PROJECT_NAME_LOCK, name);
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    // Project _meta, package creation, package _meta, aggregate edge replacement,
    // source revisions/uploads and explicit attribute writes all fence with these
    // parents. NO KEY UPDATE still permits FK checks from external _meta writers.
    sqlx::query("SELECT id FROM projects WHERE name = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(&scopes)
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT id FROM packages WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(&packages)
        .execute(&mut **tx)
        .await?;
    // Membership and global-role writers serialize on this account row.
    sqlx::query("SELECT id FROM users WHERE login = $1 FOR SHARE")
        .bind(plan.actor.as_str())
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT id FROM repositories WHERE id = ANY($1) ORDER BY id FOR KEY SHARE")
        .bind(&repositories)
        .execute(&mut **tx)
        .await?;
    let architectures = architecture_pairs(&generations, &frozen.configuration.edges);
    lock_architectures(tx, &architectures).await?;
    lock_generations(tx, &generations).await?;
    PgSigningKeys.lock_transfer_scopes(tx, &scopes).await?;

    // Do not use a snapshot taken by any statement that waited on a lock.
    if read_conditions(tx, plan, &frozen.selection).await? != frozen.configuration {
        return Err(Conflict);
    }
    check_heads(tx, plan).await?;
    check_signature_expiry(tx, frozen).await
}

pub(super) async fn check_receipts(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    frozen: &FrozenConditions,
    receipts: &[Json<Receipt>],
) -> Result<(), TransferError> {
    if receipts.len() != plan.targets.len() {
        return Err(InvalidInput);
    }
    for (target, receipt) in plan.targets.iter().zip(receipts) {
        let policy = frozen.signing(frozen.target(target).ok_or(Conflict)?);
        if receipt.repository_id != target.repository_id
            || receipt.arch != target.arch
            || receipt.producer != target.producer
            || match (policy, &receipt.signature) {
                (None, None) => false,
                (Some(policy), Some(signature)) => {
                    policy.digest != signature.policy_digest
                        || !policy
                            .fingerprint
                            .eq_ignore_ascii_case(&signature.fingerprint)
                }
                _ => true,
            }
        {
            return Err(InvalidInput);
        }
    }
    check_signature_expiry(tx, frozen).await
}

pub(super) async fn check_signature_expiry(
    tx: &mut PgTransaction<'_>,
    frozen: &FrozenConditions,
) -> Result<(), TransferError> {
    if let Some(expiry) = frozen
        .configuration
        .targets
        .iter()
        .filter_map(|target| frozen.signing(target)?.expires_at_us)
        .min()
    {
        let valid: bool = sqlx::query_scalar(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint < $1",
        )
        .bind(expiry)
        .fetch_one(&mut **tx)
        .await?;
        if !valid {
            return Err(Conflict);
        }
    }
    Ok(())
}

async fn plan_digest(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
) -> Result<Sha256, TransferError> {
    // The transfer normalizer can reorder targets; selectors and files are
    // ordered input evidence and must not be changed after preflight.
    let mut targets: Vec<_> = plan
        .targets
        .iter()
        .map(|target| {
            (
                target.repository_id,
                target.arch.as_str(),
                target.producer.as_str(),
                target.package_id,
                target.head_id,
                target.generation,
                &target.inputs,
            )
        })
        .collect();
    targets.sort_unstable();
    let document = serde_json::to_vec(&(
        "transfer-plan-v1",
        plan.kind,
        plan.source_package_id,
        plan.source_revision_id,
        &plan.actor,
        &plan.inputs,
        targets,
    ))?;
    digest(tx, document).await
}

fn generations(plan: &TransferPlan) -> Result<Generations<'_>, TransferError> {
    let mut generations = BTreeMap::new();
    for (repo, arch, generation) in plan
        .inputs
        .iter()
        .map(|i| (i.repository_id, i.arch.as_str(), i.generation))
        .chain(
            plan.targets
                .iter()
                .map(|t| (t.repository_id, t.arch.as_str(), t.generation)),
        )
    {
        if generations
            .insert((repo, arch), generation)
            .is_some_and(|old| old != generation)
        {
            return Err(Conflict);
        }
    }
    Ok(generations)
}

fn repository_ids(generations: &Generations<'_>, edges: &Edges) -> Vec<i64> {
    let mut ids: Vec<_> = generations
        .keys()
        .map(|&(repository, _)| repository)
        .collect();
    if let Edges::Aggregate(edges) = edges {
        ids.extend(edges.iter().map(|edge| edge.source_repository_id));
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn architecture_pairs<'a>(
    generations: &Generations<'a>,
    edges: &'a Edges,
) -> BTreeSet<(i64, &'a str)> {
    let mut pairs: BTreeSet<_> = generations.keys().copied().collect();
    if let Edges::Aggregate(edges) = edges {
        pairs.extend(
            edges
                .iter()
                .map(|edge| (edge.source_repository_id, edge.source_arch.as_str())),
        );
    }
    pairs
}

async fn lock_architectures(
    tx: &mut PgTransaction<'_>,
    architectures: &BTreeSet<(i64, &str)>,
) -> Result<(), TransferError> {
    let (ids, arches): (Vec<_>, Vec<_>) = architectures.iter().copied().unzip();
    sqlx::query(
        "SELECT FROM repository_architectures a
         JOIN unnest($1::bigint[], $2::text[]) wanted(repository_id, arch)
           USING (repository_id, arch)
         ORDER BY a.repository_id, a.arch FOR SHARE OF a",
    )
    .bind(&ids)
    .bind(&arches)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn lock_generations(
    tx: &mut PgTransaction<'_>,
    generations: &Generations<'_>,
) -> Result<(), TransferError> {
    let (ids, arches): (Vec<_>, Vec<_>) = generations.keys().copied().unzip();
    let states: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT f.repository_id, f.arch, f.generation FROM prpa_full_state f
         JOIN unnest($1::bigint[], $2::text[]) wanted(repository_id, arch)
           USING (repository_id, arch)
         ORDER BY f.repository_id, f.arch FOR UPDATE OF f",
    )
    .bind(&ids)
    .bind(&arches)
    .fetch_all(&mut **tx)
    .await?;
    let expected = generations
        .iter()
        .filter(|&(_, generation)| *generation != 0)
        .map(|(&pair, &generation)| (pair, generation));
    // The first replacement's zero-generation CAS fences absent state rows.
    if !states
        .iter()
        .filter(|(_, _, generation)| *generation != 0)
        .map(|(id, arch, generation)| ((*id, arch.as_str()), *generation))
        .eq(expected)
    {
        return Err(Conflict);
    }
    Ok(())
}

async fn read_conditions(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    selection: &Scope,
) -> Result<Configuration, TransferError> {
    if plan.inputs.is_empty()
        || plan.targets.is_empty()
        || plan.targets.iter().any(|target| {
            target.inputs.is_empty() || target.inputs.iter().any(|&i| i >= plan.inputs.len())
        })
    {
        return Err(InvalidInput);
    }
    let pairs: BTreeSet<_> = plan
        .targets
        .iter()
        .map(|target| (target.repository_id, target.arch.clone()))
        .collect();
    if let Scope::Explicit(selected) = selection
        && &pairs != selected
    {
        return Err(Conflict);
    }
    let edges = match plan.kind {
        TransferKind::Release => release_edges(tx, plan, selection).await?,
        TransferKind::Aggregate => aggregate_edges(tx, plan, selection, &pairs).await?,
    };
    let generations = generations(plan)?;
    let ids = repository_ids(&generations, &edges);
    let repositories: Vec<Repository> = sqlx::query_as(
        "SELECT r.id, p.id AS project_id, p.name AS project, r.name, first_arch.arch AS first_arch
         FROM repositories r JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         CROSS JOIN LATERAL (
             SELECT a.arch FROM repository_architectures a
             WHERE a.repository_id = r.id ORDER BY a.position LIMIT 1
         ) first_arch
         WHERE r.id = ANY($1) ORDER BY r.id",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    if repositories.len() != ids.len() {
        return Err(Conflict);
    }
    let architectures = architecture_pairs(&generations, &edges);
    let (ids, arches): (Vec<_>, Vec<_>) = architectures.iter().copied().unzip();
    let configured: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM repository_architectures
         JOIN unnest($1::bigint[], $2::text[]) AS wanted(repository_id, arch)
         USING (repository_id, arch)",
    )
    .bind(&ids)
    .bind(&arches)
    .fetch_one(&mut **tx)
    .await?;
    if usize::try_from(configured).ok() != Some(architectures.len()) {
        return Err(Conflict);
    }
    let mut policies = BTreeMap::new();
    let targets = read_signing(tx, plan, &edges, &repositories, &mut policies).await?;
    Ok(Configuration {
        repositories,
        edges,
        targets,
        policies,
    })
}

async fn release_edges(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    selection: &Scope,
) -> Result<Edges, TransferError> {
    let source: BTreeSet<_> = plan
        .inputs
        .iter()
        .map(|input| (input.repository_id, input.arch.as_str()))
        .collect();
    let (sources, arches): (Vec<_>, Vec<_>) = source.iter().copied().unzip();
    // Keep unmatched edges: an archived destination or one without a matching
    // architecture cannot silently disappear from an implicit request.
    let configured: Vec<(i64, i64, String, bool)> = sqlx::query_as(
        "SELECT edge.repository_id, edge.target_repository_id, selected.arch,
                (p.deleted_at IS NULL AND a.arch IS NOT NULL) AS available
         FROM unnest($1::bigint[], $2::text[]) selected(repository_id, arch)
         JOIN repository_release_targets edge USING (repository_id)
         JOIN repositories r ON r.id = edge.target_repository_id
         JOIN projects p ON p.id = r.project_id
         LEFT JOIN repository_architectures a ON a.repository_id = r.id AND a.arch = selected.arch",
    )
    .bind(&sources)
    .bind(&arches)
    .fetch_all(&mut **tx)
    .await?;

    let mut matched = BTreeSet::new();
    let mut implicit_edges = BTreeSet::new();
    for (source, destination, arch, available) in configured {
        let arch: Arch = arch.try_into()?;
        if let Scope::Explicit(selected) = selection
            && !selected.contains(&(destination, arch.clone()))
        {
            continue;
        }
        if matches!(selection, Scope::All) {
            implicit_edges.insert((source, destination));
        }
        if available {
            matched.insert((source, destination, arch));
        }
    }
    if matched
        .iter()
        .map(|(source, destination, _)| (*source, *destination))
        .collect::<BTreeSet<_>>()
        != implicit_edges
        && matches!(selection, Scope::All)
    {
        return Err(Conflict);
    }
    let mut expected = BTreeSet::new();
    for target in &plan.targets {
        for &i in &target.inputs {
            let input = &plan.inputs[i];
            if target.arch != input.arch {
                return Err(Conflict);
            }
            expected.insert((
                input.repository_id,
                target.repository_id,
                target.arch.clone(),
            ));
        }
    }
    if expected != matched {
        return Err(Conflict);
    }
    Ok(Edges::Release(matched))
}

async fn aggregate_edges(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    selection: &Scope,
    pairs: &BTreeSet<Pair>,
) -> Result<Edges, TransferError> {
    let (ids, arches): (Vec<_>, Vec<_>) =
        pairs.iter().map(|(id, arch)| (*id, arch.as_str())).unzip();
    let edges: Vec<AggregateEdge> = sqlx::query_as(
        "SELECT repository_id, arch, position, source_repository_id, source_arch,
                source_package, binaries, no_sources, no_updateinfo, resign
         FROM aggregate_inputs
         WHERE revision_id = $1 AND ($2 OR (repository_id, arch) IN (
             SELECT * FROM unnest($3::bigint[], $4::text[])
         ))
         ORDER BY repository_id, arch, position",
    )
    .bind(plan.source_revision_id)
    .bind(matches!(selection, Scope::All))
    .bind(&ids)
    .bind(&arches)
    .fetch_all(&mut **tx)
    .await?;
    let mappings: BTreeSet<_> = edges
        .iter()
        .map(|edge| (edge.repository_id, edge.arch.as_str()))
        .collect();
    if !mappings
        .into_iter()
        .eq(pairs.iter().map(|(id, arch)| (*id, arch.as_str())))
    {
        return Err(Conflict);
    }
    for target in &plan.targets {
        for &i in &target.inputs {
            let input = &plan.inputs[i];
            if !edges.iter().any(|edge| edge_matches(edge, target, input)) {
                return Err(Conflict);
            }
        }
    }
    Ok(Edges::Aggregate(edges))
}

fn edge_matches(edge: &AggregateEdge, target: &TransferTarget, input: &TransferInput) -> bool {
    edge.repository_id == target.repository_id
        && edge.arch == target.arch.as_str()
        && edge.source_repository_id == input.repository_id
        && edge.source_arch == input.arch.as_str()
        && edge
            .source_package
            .as_deref()
            .is_none_or(|package| package == input.producer.as_str())
}

async fn read_signing(
    tx: &mut PgTransaction<'_>,
    plan: &TransferPlan,
    edges: &Edges,
    repositories: &[Repository],
    policies: &mut BTreeMap<i64, Option<SigningPolicy>>,
) -> Result<Vec<FrozenTarget>, TransferError> {
    let mut targets = Vec::with_capacity(plan.targets.len());
    for target in &plan.targets {
        let repository = repositories
            .binary_search_by_key(&target.repository_id, |repo| repo.id)
            .ok()
            .map(|index| &repositories[index])
            .ok_or(Conflict)?;
        let mut explicitly_sign = false;
        let mut preserve = false;
        let mut automatic = false;
        for &i in &target.inputs {
            let input = &plan.inputs[i];
            if input.files.iter().any(|file| {
                let name = file.filename.as_str();
                name.ends_with(".rpm") || SignedFormat::for_name(name).is_some()
            }) {
                match edges {
                    Edges::Release(_) => automatic = true,
                    Edges::Aggregate(edges) => {
                        for edge in edges
                            .iter()
                            .filter(|edge| edge_matches(edge, target, input))
                        {
                            match edge.resign {
                                Some(true) => explicitly_sign = true,
                                Some(false) => preserve = true,
                                None => automatic = true,
                            }
                        }
                    }
                }
            }
        }
        let policy = match policies.entry(repository.project_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(read_policy(tx, repository).await?),
        };
        let required = explicitly_sign || (automatic && policy.is_some());
        // A single receipt represents one target signing operation. It cannot
        // both preserve and replace signatures of the same selected inputs.
        if required && (preserve || policy.is_none()) {
            return Err(Conflict);
        }
        targets.push(FrozenTarget {
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: target.producer.clone(),
            signing_project: required.then_some(repository.project_id),
        });
    }
    targets.sort_unstable_by(|a, b| {
        (a.repository_id, a.arch.as_str(), a.producer.as_str()).cmp(&(
            b.repository_id,
            b.arch.as_str(),
            b.producer.as_str(),
        ))
    });
    if targets.iter().zip(targets.iter().skip(1)).any(|(a, b)| {
        a.repository_id == b.repository_id && a.arch == b.arch && a.producer == b.producer
    }) {
        return Err(InvalidInput);
    }
    Ok(targets)
}

async fn read_policy(
    tx: &mut PgTransaction<'_>,
    repository: &Repository,
) -> Result<Option<SigningPolicy>, TransferError> {
    let name = ProjectName::try_from(repository.project.as_str())?;
    let Some((id, project_id, fingerprint, expires_at)) =
        PgSigningKeys.resolve_transfer_key(tx, &name).await?
    else {
        return Ok(None);
    };
    let key = Key {
        id,
        project_id,
        fingerprint,
        expires_at_us: expires_at
            .map(|time| time.unix_timestamp() * 1_000_000 + i64::from(time.microsecond())),
    };
    Ok(Some(SigningPolicy {
        digest: digest(tx, serde_json::to_vec(&("transfer-signing-v1", &key))?).await?,
        fingerprint: key.fingerprint,
        expires_at_us: key.expires_at_us,
    }))
}

async fn digest(tx: &mut PgTransaction<'_>, document: Vec<u8>) -> Result<Sha256, TransferError> {
    let encoded: String = sqlx::query_scalar("SELECT encode(sha256($1), 'hex')")
        .bind(document)
        .fetch_one(&mut **tx)
        .await?;
    Ok(encoded.try_into()?)
}

async fn check_heads(tx: &mut PgTransaction<'_>, plan: &TransferPlan) -> Result<(), TransferError> {
    let (source_project, source_name, release_name): (i64, String, Option<String>) =
        sqlx::query_as(
            "SELECT k.project_id, k.name, k.releasename
         FROM packages k JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
         WHERE k.id = $1 AND k.deleted_at IS NULL
           AND $2 = (SELECT id FROM source_revisions WHERE package_id = k.id
                     ORDER BY rev DESC LIMIT 1)
           AND NOT EXISTS (SELECT FROM source_uploads WHERE package_id = k.id)",
        )
        .bind(plan.source_package_id)
        .bind(plan.source_revision_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Conflict)?;
    let mut input_packages = Vec::with_capacity(plan.inputs.len());
    let mut input_revisions = Vec::with_capacity(plan.inputs.len());
    let mut input_repos = Vec::with_capacity(plan.inputs.len());
    let mut input_producers = Vec::with_capacity(plan.inputs.len());
    for input in &plan.inputs {
        input_packages.push(input.package_id);
        input_revisions.push(input.revision_id);
        input_repos.push(input.repository_id);
        input_producers.push(input.producer.as_str());
    }
    let inputs_valid: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (
            SELECT FROM unnest($1::bigint[], $2::bigint[], $3::bigint[], $4::text[])
                 i(package_id, revision_id, repository_id, producer)
            WHERE NOT EXISTS (
                SELECT FROM packages k
                JOIN projects p ON p.id = k.project_id AND p.deleted_at IS NULL
                JOIN repositories r ON r.project_id = p.id AND r.id = i.repository_id
                WHERE k.id = i.package_id AND k.deleted_at IS NULL
                  AND (i.producer = k.name OR starts_with(i.producer, k.name || ':'))
                  AND i.revision_id = (SELECT id FROM source_revisions WHERE package_id = k.id
                                       ORDER BY rev DESC LIMIT 1)
                  AND NOT EXISTS (SELECT 1 FROM source_uploads WHERE package_id = k.id)
            )
         )",
    )
    .bind(&input_packages)
    .bind(&input_revisions)
    .bind(&input_repos)
    .bind(&input_producers)
    .fetch_one(&mut **tx)
    .await?;
    if !inputs_valid {
        return Err(Conflict);
    }
    let target_name = match plan.kind {
        TransferKind::Release => release_name.as_deref().unwrap_or(&source_name),
        TransferKind::Aggregate => &source_name,
    };
    let target_repos: Vec<_> = plan
        .targets
        .iter()
        .map(|target| target.repository_id)
        .collect();
    let heads: Vec<DestinationHead> = sqlx::query_as(
        "SELECT r.id AS repository_id, r.project_id, k.id AS package_id,
                (SELECT id FROM source_revisions WHERE package_id = k.id
                 ORDER BY rev DESC LIMIT 1) AS head_id,
                EXISTS (SELECT 1 FROM source_uploads WHERE package_id = k.id) AS upload
         FROM repositories r LEFT JOIN packages k
           ON k.project_id = r.project_id AND k.name = $2 AND k.deleted_at IS NULL
         WHERE r.id = ANY($1) ORDER BY r.id",
    )
    .bind(&target_repos)
    .bind(target_name)
    .fetch_all(&mut **tx)
    .await?;
    for target in &plan.targets {
        let head = heads
            .binary_search_by_key(&target.repository_id, |head| head.repository_id)
            .ok()
            .map(|index| &heads[index])
            .ok_or(Conflict)?;
        if head.upload || head.package_id != target.package_id || head.head_id != target.head_id {
            return Err(Conflict);
        }
        let flavor = suffix(target_name, &target.producer).ok_or(Conflict)?;
        match plan.kind {
            TransferKind::Release => {
                for &i in &target.inputs {
                    let input = &plan.inputs[i];
                    if input.package_id != plan.source_package_id
                        || input.revision_id != plan.source_revision_id
                        || suffix(&source_name, &input.producer) != Some(flavor)
                    {
                        return Err(Conflict);
                    }
                }
            }
            TransferKind::Aggregate => {
                if head.project_id != source_project
                    || head.package_id != Some(plan.source_package_id)
                {
                    return Err(Conflict);
                }
            }
        }
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct DestinationHead {
    repository_id: i64,
    project_id: i64,
    package_id: Option<i64>,
    head_id: Option<i64>,
    upload: bool,
}

fn suffix<'a>(package: &str, producer: &'a MultibuildName) -> Option<&'a str> {
    producer
        .as_str()
        .strip_prefix(package)
        .filter(|suffix| suffix.is_empty() || suffix.starts_with(':'))
}
