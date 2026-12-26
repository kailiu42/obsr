//! Validation of untrusted, decompressed BitBake plan reports.

mod preflight;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use obsr_model::scm::CommitSha;
use obsr_model::types::{MultibuildName, ProjectName};
use obsr_model::yocto::{
    LayerPath, YoctoChangeOrigin, YoctoDirectCause, YoctoPackageKind, YoctoPlanOutput,
    YoctoPlanUnit, YoctoSkipReason,
};

/// Limits applied before allocating the wire DTO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanLimits {
    /// Maximum decompressed document size.
    pub max_bytes: usize,
    /// Maximum decoded UTF-8 size of any string or object key.
    pub max_string_bytes: usize,
    /// Maximum number of elements or keys in any JSON array or object.
    pub max_collection_entries: usize,
    /// Maximum number of plan unit records.
    pub max_units: usize,
    /// Maximum total number of dependency edges across units.
    pub max_edges: usize,
}

impl Default for PlanLimits {
    fn default() -> Self {
        Self {
            max_bytes: 16 * 1024 * 1024,
            max_string_bytes: 16 * 1024,
            max_collection_entries: 16_384,
            max_units: 16_384,
            max_edges: 131_072,
        }
    }
}

/// Trusted inputs from the claimed immutable build context, not the plan report.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PlanContext {
    /// Included source trees indexed by their project names.
    pub layers: BTreeMap<ProjectName, LayerSnapshot>,
    /// Regular files removed in this plan's revision comparison, keyed by layer.
    ///
    /// Derive these records from the compared snapshots, never from the planner report.
    pub removed_files: BTreeMap<ProjectName, BTreeSet<LayerPath>>,
    /// Already resolved `AUTOREV` revisions keyed by BitBake `PN`.
    pub resolved_autorev: BTreeMap<String, CommitSha>,
    /// Configured BitBake targets, including any `:do_…` selectors.
    pub targets: BTreeSet<String>,
    /// Trusted external target-to-unit resolutions, keyed by the configured target.
    ///
    /// In v1, an alias such as `virtual/kernel` has no provider link in the
    /// report itself. A successful claim for such a target needs an override;
    /// the validator never guesses a provider.
    pub target_overrides: BTreeMap<String, MultibuildName>,
    /// Resource limits for the untrusted report.
    pub limits: PlanLimits,
}

/// Trusted source tree metadata. Exclude symlinks, directories and other
/// non-regular entries from `regular_files`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerSnapshot {
    pub commit: CommitSha,
    pub regular_files: BTreeSet<LayerPath>,
}

/// Validated resolution of an individual configured target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TargetResolution {
    Unit(MultibuildName),
    Skipped(YoctoSkipReason),
}

/// A plan with checked provenance, target coverage, and graph integrity.
#[derive(Clone)]
pub struct ValidatedPlan {
    graph: PlanGraph,
    targets: BTreeMap<String, TargetResolution>,
}

impl fmt::Debug for ValidatedPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedPlan")
            .field("unit_count", &self.graph.output.units.len())
            .field("target_count", &self.targets.len())
            .finish_non_exhaustive()
    }
}

impl ValidatedPlan {
    /// The plan's graph, independent of provenance and target resolutions.
    #[must_use]
    pub fn graph(&self) -> &PlanGraph {
        &self.graph
    }

    /// The validated wire DTO, retaining source and append order.
    #[must_use]
    pub fn output(&self) -> &YoctoPlanOutput {
        self.graph.output()
    }

    #[must_use]
    pub fn unit(&self, name: &MultibuildName) -> Option<&YoctoPlanUnit> {
        self.graph.unit(name)
    }

    /// Visit dependencies before dependents, breaking ties by unit name.
    pub fn topological(&self) -> impl Iterator<Item = &YoctoPlanUnit> {
        self.graph.topological()
    }

    #[must_use]
    pub fn targets(&self) -> &BTreeMap<String, TargetResolution> {
        &self.targets
    }
}

/// An indexed plan with checked graph integrity, but no proof of provenance
/// or configured target resolution.
#[derive(Clone)]
pub struct PlanGraph {
    output: YoctoPlanOutput,
    by_name: BTreeMap<MultibuildName, usize>,
    order: Vec<usize>,
}

impl fmt::Debug for PlanGraph {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanGraph")
            .field("unit_count", &self.output.units.len())
            .finish_non_exhaustive()
    }
}

impl PlanGraph {
    /// The wire DTO, retaining source and append order.
    #[must_use]
    pub fn output(&self) -> &YoctoPlanOutput {
        &self.output
    }

    #[must_use]
    pub fn unit(&self, name: &MultibuildName) -> Option<&YoctoPlanUnit> {
        self.by_name
            .get(name)
            .map(|&index| &self.output.units[index])
    }

    /// Visit dependencies before dependents, breaking ties by unit name.
    pub fn topological(&self) -> impl Iterator<Item = &YoctoPlanUnit> {
        self.order.iter().map(|&index| &self.output.units[index])
    }
}

/// Validation failures deliberately omit runner-supplied text, which may
/// contain credentials (even in JSON keys or in a value of the wrong type).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PlanError {
    ByteLimit,
    StringLimit,
    CollectionLimit,
    UnitLimit,
    EdgeLimit,
    DuplicateKey,
    InvalidJson,
    InvalidDocument,
    InvalidUnit,
    DuplicateUnit,
    InvalidRecipe,
    InvalidAppend,
    InvalidSkipReason,
    Downloads,
    UnknownDependency,
    DuplicateDependency,
    DependencyCycle,
    InvalidDirectCause,
    InvalidRoot,
    UnknownRevision,
    UnknownSkippedTarget,
    AmbiguousTarget,
    UncoveredTarget,
    ConflictingTarget,
    UnreachableUnit,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ByteLimit => "plan exceeds the decompressed byte limit",
            Self::StringLimit => "plan exceeds the string byte limit",
            Self::CollectionLimit => "plan exceeds the collection entry limit",
            Self::UnitLimit => "plan exceeds the unit count limit",
            Self::EdgeLimit => "plan exceeds the dependency edge limit",
            Self::DuplicateKey => "plan contains a duplicate JSON key",
            Self::InvalidJson => "plan is not valid JSON within supported nesting limits",
            Self::InvalidDocument => "plan does not match the supported wire schema",
            Self::InvalidUnit => "plan contains an invalid BitBake recipe name or unit kind",
            Self::DuplicateUnit => "plan contains a duplicate unit",
            Self::InvalidRecipe => "plan recipe is not a .bb regular file in its layer snapshot",
            Self::InvalidAppend => {
                "plan append is not a .bbappend regular file in its layer snapshot"
            }
            Self::InvalidSkipReason => "plan contains an invalid skip reason",
            Self::Downloads => "plan contains invalid or incompatible download requirements",
            Self::UnknownDependency => "plan dependency does not identify a reported unit",
            Self::DuplicateDependency => "plan contains a duplicate dependency edge",
            Self::DependencyCycle => "plan dependencies contain a cycle",
            Self::InvalidDirectCause => "plan contains an invalid immediate change attribution",
            Self::InvalidRoot => "plan attribution root is not the unit or one of its dependencies",
            Self::UnknownRevision => "plan change attribution references an untrusted revision",
            Self::UnknownSkippedTarget => "plan skips an unconfigured target",
            Self::AmbiguousTarget => "configured target matches multiple plan units",
            Self::UncoveredTarget => "configured target neither resolves nor reports a skip",
            Self::ConflictingTarget => "configured target has conflicting resolutions",
            Self::UnreachableUnit => "plan contains a unit outside the configured target closure",
        })
    }
}

impl std::error::Error for PlanError {}

/// Parse raw decompressed bytes and validate the report against its immutable context.
///
/// # Errors
///
/// Returns an error for resource limits, invalid JSON or wire data, inconsistent
/// dependencies or target coverage, or source claims outside the trusted context.
pub fn parse_plan(bytes: &[u8], context: &PlanContext) -> Result<ValidatedPlan, PlanError> {
    let output = parse_output(bytes, &context.limits)?;
    let (plan, graph) = index_graph(output, Some(context))?;
    let (targets, roots) = resolve_targets(&plan.output, &plan.by_name, context)?;
    graph.validate_closure(roots)?;
    Ok(ValidatedPlan {
        graph: plan,
        targets,
    })
}

/// Parse decompressed bytes from a digest-verified installed plan.
///
/// This rechecks report shape and graph integrity. It does not check source
/// provenance or target coverage; that requires [`parse_plan`] before installation.
///
/// # Errors
///
/// Returns an error for resource limits, invalid JSON or wire data, or an
/// inconsistent graph.
pub fn parse_installed_graph(bytes: &[u8], limits: &PlanLimits) -> Result<PlanGraph, PlanError> {
    let output = parse_output(bytes, limits)?;
    for reason in output.skipped_targets.values() {
        validate_skip(reason, true)?;
    }
    let (plan, _) = index_graph(output, None)?;
    Ok(plan)
}

fn parse_output(bytes: &[u8], limits: &PlanLimits) -> Result<YoctoPlanOutput, PlanError> {
    preflight::check(bytes, limits)?;
    serde_json::from_slice(bytes).map_err(|_| PlanError::InvalidDocument)
}

fn index_graph(
    output: YoctoPlanOutput,
    context: Option<&PlanContext>,
) -> Result<(PlanGraph, Graph), PlanError> {
    let units = &output.units;
    let mut by_name = BTreeMap::new();
    for (index, unit) in units.iter().enumerate() {
        if by_name.insert(unit.unit.clone(), index).is_some() {
            return Err(PlanError::DuplicateUnit);
        }
        validate_unit(unit, context)?;
    }
    output
        .download_objects()
        .map_err(|_| PlanError::Downloads)?;
    let graph = Graph::new(units, &by_name)?;
    let order = graph.topological(units)?;
    graph.validate_roots(units, &by_name, &order)?;
    Ok((
        PlanGraph {
            output,
            by_name,
            order,
        },
        graph,
    ))
}

fn recipe_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn regular_file(context: &PlanContext, layer: &ProjectName, path: &LayerPath) -> bool {
    context
        .layers
        .get(layer)
        .is_some_and(|snapshot| snapshot.regular_files.contains(path))
}

fn has_extension(path: &LayerPath, extension: &str) -> bool {
    Path::new(path.as_str())
        .extension()
        .is_some_and(|ext| ext == extension)
}

fn validate_skip(reason: &YoctoSkipReason, is_target: bool) -> Result<(), PlanError> {
    let valid = match reason {
        YoctoSkipReason::Excluded { details } => !details.trim().is_empty(),
        YoctoSkipReason::MissingProvider { provider } => {
            !provider.trim().is_empty() && !provider.chars().any(char::is_control)
        }
        YoctoSkipReason::MissingTarget => is_target,
    };
    if valid {
        Ok(())
    } else {
        Err(PlanError::InvalidSkipReason)
    }
}

fn validate_unit(unit: &YoctoPlanUnit, context: Option<&PlanContext>) -> Result<(), PlanError> {
    if !recipe_name(&unit.pn) || unit.kind == YoctoPackageKind::Append {
        return Err(PlanError::InvalidUnit);
    }
    if !has_extension(&unit.recipe_path, "bb")
        || context.is_some_and(|ctx| !regular_file(ctx, &unit.layer, &unit.recipe_path))
    {
        return Err(PlanError::InvalidRecipe);
    }
    for append in &unit.appends {
        if !has_extension(&append.path, "bbappend")
            || context.is_some_and(|ctx| !regular_file(ctx, &append.layer, &append.path))
        {
            return Err(PlanError::InvalidAppend);
        }
    }
    if let Some(reason) = &unit.skip_reason {
        validate_skip(reason, false)?;
    }
    if let Some(reason) = &unit.reason {
        for direct in &reason.direct {
            let valid = match direct {
                YoctoDirectCause::Variable { name } => !name.trim().is_empty(),
                YoctoDirectCause::File { layer, path } => context.is_none_or(|ctx| {
                    ctx.layers.get(layer).is_some_and(|snapshot| {
                        snapshot.regular_files.contains(path)
                            || ctx
                                .removed_files
                                .get(layer)
                                .is_some_and(|paths| paths.contains(path))
                    })
                }),
                YoctoDirectCause::Dependency { .. } => continue, // Checked against indexed edges.
            };
            if !valid {
                return Err(PlanError::InvalidDirectCause);
            }
        }
        let trusted_origin = context.is_none_or(|ctx| match &reason.origin {
            Some(YoctoChangeOrigin::LayerCommit { layer, commit }) => ctx
                .layers
                .get(layer)
                .is_some_and(|snapshot| snapshot.commit == *commit),
            Some(YoctoChangeOrigin::Autorev { pn, revision }) => {
                ctx.resolved_autorev.get(pn) == Some(revision)
            }
            None => true,
        });
        if !trusted_origin {
            return Err(PlanError::UnknownRevision);
        }
    }
    Ok(())
}

fn target_base(target: &str) -> &str {
    if let Some((name, task)) = target.split_once(":do_")
        && !task.is_empty()
        && task.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        name
    } else {
        target
    }
}

type ResolvedTargets = (BTreeMap<String, TargetResolution>, Vec<usize>);

fn resolve_targets(
    output: &YoctoPlanOutput,
    by_name: &BTreeMap<MultibuildName, usize>,
    context: &PlanContext,
) -> Result<ResolvedTargets, PlanError> {
    for (target, reason) in &output.skipped_targets {
        if !context.targets.contains(target) {
            return Err(PlanError::UnknownSkippedTarget);
        }
        validate_skip(reason, true)?;
    }
    // A name can match by unit, by PN, or by both. Two different matching
    // units are ambiguous unless a trusted override selects one explicitly.
    let mut lookup = BTreeMap::new();
    for (index, unit) in output.units.iter().enumerate() {
        for name in [unit.pn.as_str(), unit.unit.as_str()] {
            lookup
                .entry(name)
                .and_modify(|entry| {
                    if *entry != Some(index) {
                        *entry = None;
                    }
                })
                .or_insert(Some(index));
        }
    }
    let mut targets = BTreeMap::new();
    let mut roots = Vec::new();
    for target in &context.targets {
        let base = target_base(target);
        let found = match context.target_overrides.get(target) {
            Some(unit) => by_name.get(unit).copied(),
            None if base.starts_with("virtual/") => None,
            None => match lookup.get(base) {
                Some(None) => return Err(PlanError::AmbiguousTarget),
                found => found.copied().flatten(),
            },
        };
        let skipped = output.skipped_targets.get(target);
        let resolution = if let Some(index) = found {
            roots.push(index);
            let unit = &output.units[index];
            match (&unit.skip_reason, skipped) {
                (None, None) => TargetResolution::Unit(unit.unit.clone()),
                (Some(reason), None) => TargetResolution::Skipped(reason.clone()),
                (Some(reason), Some(report)) if reason == report => {
                    TargetResolution::Skipped(reason.clone())
                }
                _ => return Err(PlanError::ConflictingTarget),
            }
        } else if let Some(reason) = skipped {
            TargetResolution::Skipped(reason.clone())
        } else {
            return Err(PlanError::UncoveredTarget);
        };
        targets.insert(target.clone(), resolution);
    }
    Ok((targets, roots))
}

struct Graph {
    dependencies: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
}

impl Graph {
    fn new(
        units: &[YoctoPlanUnit],
        by_name: &BTreeMap<MultibuildName, usize>,
    ) -> Result<Self, PlanError> {
        let mut dependencies = Vec::with_capacity(units.len());
        let mut dependents = vec![Vec::new(); units.len()];
        for (index, unit) in units.iter().enumerate() {
            let mut edges = Vec::with_capacity(unit.dependencies.len());
            for dependency in &unit.dependencies {
                let &dep = by_name
                    .get(dependency)
                    .ok_or(PlanError::UnknownDependency)?;
                edges.push(dep);
                dependents[dep].push(index);
            }
            edges.sort_unstable();
            if edges.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(PlanError::DuplicateDependency);
            }
            if let Some(reason) = &unit.reason {
                for direct in &reason.direct {
                    if let YoctoDirectCause::Dependency { unit } = direct
                        && !by_name
                            .get(unit)
                            .is_some_and(|dep| edges.binary_search(dep).is_ok())
                    {
                        return Err(PlanError::InvalidDirectCause);
                    }
                }
            }
            dependencies.push(edges);
        }
        Ok(Self {
            dependencies,
            dependents,
        })
    }

    fn topological(&self, units: &[YoctoPlanUnit]) -> Result<Vec<usize>, PlanError> {
        let mut remaining: Vec<_> = self.dependencies.iter().map(Vec::len).collect();
        let mut ready: BTreeSet<_> = remaining
            .iter()
            .enumerate()
            .filter(|&(_, count)| *count == 0)
            .map(|(index, _)| (&units[index].unit, index))
            .collect();
        let mut order = Vec::with_capacity(units.len());
        while let Some((_, index)) = ready.pop_first() {
            order.push(index);
            for &dependent in &self.dependents[index] {
                remaining[dependent] -= 1;
                if remaining[dependent] == 0 {
                    ready.insert((&units[dependent].unit, dependent));
                }
            }
        }
        if order.len() != units.len() {
            return Err(PlanError::DependencyCycle);
        }
        Ok(order)
    }

    fn validate_roots(
        &self,
        units: &[YoctoPlanUnit],
        by_name: &BTreeMap<MultibuildName, usize>,
        order: &[usize],
    ) -> Result<(), PlanError> {
        let mut queries = BTreeMap::<_, Vec<_>>::new();
        for (index, unit) in units.iter().enumerate() {
            if let Some(root) = unit
                .reason
                .as_ref()
                .and_then(|reason| reason.root_unit.as_ref())
            {
                let &root = by_name.get(root).ok_or(PlanError::InvalidRoot)?;
                if root != index && self.dependencies[index].binary_search(&root).is_err() {
                    queries.entry(root).or_default().push(index);
                }
            }
        }
        if queries.is_empty() {
            return Ok(());
        }
        // Propagate 64 independent reachability queries in a single DAG pass.
        // This avoids a graph walk per record and quadratic closure storage.
        let queries: Vec<_> = queries.into_iter().collect();
        let mut masks = vec![0u64; units.len()];
        for batch in queries.chunks(u64::BITS as usize) {
            masks.fill(0);
            for (bit, (root, _)) in batch.iter().enumerate() {
                masks[*root] |= 1 << bit;
            }
            for &index in order {
                let mask = masks[index];
                if mask != 0 {
                    for &dependent in &self.dependents[index] {
                        masks[dependent] |= mask;
                    }
                }
            }
            for (bit, (_, users)) in batch.iter().enumerate() {
                if users.iter().any(|&index| masks[index] & (1 << bit) == 0) {
                    return Err(PlanError::InvalidRoot);
                }
            }
        }
        Ok(())
    }

    fn validate_closure(&self, roots: Vec<usize>) -> Result<(), PlanError> {
        let mut seen = vec![false; self.dependencies.len()];
        let mut pending = roots;
        pending.retain(|&index| !std::mem::replace(&mut seen[index], true));
        while let Some(index) = pending.pop() {
            pending.extend(
                self.dependencies[index]
                    .iter()
                    .copied()
                    .filter(|&dependency| !std::mem::replace(&mut seen[dependency], true)),
            );
        }
        if seen.into_iter().all(|seen| seen) {
            Ok(())
        } else {
            Err(PlanError::UnreachableUnit)
        }
    }
}

#[cfg(test)]
mod tests;
