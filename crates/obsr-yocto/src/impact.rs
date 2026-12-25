//! Signature comparison and impact analysis for a validated Yocto plan.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use obsr_model::{
    types::{MultibuildName, Sha256},
    yocto::{YoctoChangeOrigin, YoctoDirectCause, YoctoPackageKind, YoctoPlanUnit},
};
use sha2::{Digest, Sha256 as Sha256Digest};

use crate::plan::{TargetResolution, ValidatedPlan};

#[cfg(test)]
mod tests;

/// Computes the v1 signature from every `(task, unihash)` pair in the closure.
///
/// The wire bytes are compact UTF-8 JSON, sorted lexicographically by both
/// fields. Duplicate pairs, if present, are preserved.
#[must_use]
pub fn canonical_signature(tasks: &[(&str, &str)]) -> Sha256 {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut writer = DigestWriter(Sha256Digest::new());
    write_canonical(&mut writer, tasks)
        .expect("serializing string pairs into a digest is infallible");
    let mut hex = String::with_capacity(64);
    for byte in writer.0.finalize() {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hex.try_into().expect("SHA-256 encoded as lowercase hex")
}

fn write_canonical(writer: impl Write, tasks: &[(&str, &str)]) -> serde_json::Result<()> {
    if tasks.is_sorted() {
        serde_json::to_writer(writer, tasks)
    } else {
        let mut sorted = tasks.to_vec();
        sorted.sort_unstable();
        serde_json::to_writer(writer, &sorted)
    }
}

struct DigestWriter(Sha256Digest);

impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Checks a signature only when the complete task data is available.
///
/// `None` means unchecked; `Some(&[])` is a known empty closure. In particular,
/// the plan's `missing_sstate` field is not task data.
#[must_use]
pub fn compare_task_data(expected: &Sha256, tasks: Option<&[(&str, &str)]>) -> Option<bool> {
    tasks.map(|tasks| canonical_signature(tasks).eq(expected))
}

/// Result history for one exact unit in the composition repository and arch.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct History {
    /// Last successful signature already confirmed by a plan.
    pub last_success: Option<Sha256>,
    /// Latest unconfirmed actual success; a matching plan can confirm it.
    pub actual_success: Option<Sha256>,
    /// Last applicable failure signature, not a blocked outcome.
    pub failed: Option<Sha256>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignatureAction {
    Build,
    Reuse,
    Hold,
}

fn signature_action<T: Eq>(
    signature: &T,
    last_success: Option<&T>,
    actual_success: Option<&T>,
    failed: Option<&T>,
    force: bool,
) -> SignatureAction {
    if force {
        SignatureAction::Build
    } else if failed == Some(signature) {
        SignatureAction::Hold
    } else if last_success == Some(signature) || actual_success == Some(signature) {
        SignatureAction::Reuse
    } else {
        SignatureAction::Build
    }
}

/// Whether a planned unit currently needs execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitImpact {
    /// Executable signature change or explicit rebuild.
    Changed,
    /// Already successful with this signature.
    Unchanged,
    /// A failure on this signature suppresses automatic retry.
    Held,
    /// A prerequisite is held or skipped.
    Blocked,
    /// BitBake skipped the unit.
    Skipped,
}

/// Attribution assembled for an executable change.
#[derive(Debug, Eq, PartialEq)]
pub struct ImpactReason<'a> {
    /// Immediate inputs or dependencies reported by BitBake.
    pub direct: &'a [YoctoDirectCause],
    /// All evidenced roots in unit-name order, with known origins when available.
    pub roots: BTreeMap<&'a MultibuildName, Option<&'a YoctoChangeOrigin>>,
}

/// Impact of a plan, in dependency-before-dependent order.
#[derive(Debug)]
pub struct Impact<'a> {
    plan: &'a ValidatedPlan,
    changed: Vec<&'a MultibuildName>,
    changed_targets: Vec<&'a MultibuildName>,
    roots: Vec<&'a MultibuildName>,
    forced: BTreeSet<&'a MultibuildName>,
    states: BTreeMap<&'a MultibuildName, UnitImpact>,
    causes: BTreeMap<&'a MultibuildName, Cause<'a>>,
}

#[derive(Debug)]
struct Cause<'a> {
    direct: &'a [YoctoDirectCause],
    reported_root: Option<&'a MultibuildName>,
    reported_origin: Option<&'a YoctoChangeOrigin>,
    own_input: bool,
    own_origin: Option<&'a YoctoChangeOrigin>,
}

impl<'a> Cause<'a> {
    fn from_unit(unit: &'a YoctoPlanUnit) -> Option<Self> {
        let cause = unit.reason.as_ref()?;
        let root = cause.root_unit.as_ref();
        let has_direct_input = cause.direct.iter().any(|direct| {
            matches!(
                direct,
                YoctoDirectCause::Variable { .. } | YoctoDirectCause::File { .. }
            )
        });
        let own_origin = cause.origin.as_ref().filter(|origin| {
            root.is_none_or(|root| root == &unit.unit)
                && origin_matches_unit(unit, origin)
                // A layer may contain many units without changes to their inputs.
                && (matches!(origin, YoctoChangeOrigin::Autorev { .. })
                    || has_direct_input
                    || root == Some(&unit.unit))
        });
        Some(Self {
            direct: &cause.direct,
            reported_root: root,
            reported_origin: cause.origin.as_ref(),
            own_input: has_direct_input || own_origin.is_some(),
            own_origin,
        })
    }
}

impl<'a> Impact<'a> {
    pub(crate) fn plan(&self) -> &'a ValidatedPlan {
        self.plan
    }

    /// Executable units, including configured images/SDKs and force-only rebuilds.
    #[must_use]
    pub fn changed(&self) -> &[&'a MultibuildName] {
        &self.changed
    }

    /// The configured image and SDK units in [`Self::changed`].
    #[must_use]
    pub fn changed_targets(&self) -> &[&'a MultibuildName] {
        &self.changed_targets
    }

    /// Executable self-input roots, excluding configured images and SDKs.
    #[must_use]
    pub fn roots(&self) -> &[&'a MultibuildName] {
        &self.roots
    }

    /// Whether this executable unit was explicitly requested to bypass sstate.
    #[must_use]
    pub fn is_forced(&self, unit: &MultibuildName) -> bool {
        self.forced.contains(unit)
    }

    /// Returns the decision for a planned unit.
    #[must_use]
    pub fn state(&self, unit: &MultibuildName) -> Option<UnitImpact> {
        self.states.get(unit).copied()
    }

    /// Follows dependency attributions and collects all known roots once.
    #[must_use]
    pub fn reason(&self, unit: &MultibuildName) -> Option<ImpactReason<'a>> {
        let (&name, cause) = self.causes.get_key_value(unit)?;
        let mut reason = ImpactReason {
            direct: cause.direct,
            roots: BTreeMap::new(),
        };
        let mut seen = BTreeSet::from([name]);
        let mut pending = vec![(name, cause)];
        let mut origin_hints = BTreeMap::new();
        while let Some((name, cause)) = pending.pop() {
            if cause.own_input {
                reason.roots.insert(name, cause.own_origin);
            }
            if let Some(root) = cause.reported_root
                && root != name
                && let Some(origin) = cause.reported_origin
                && self.causes.get(root).is_some_and(|cause| cause.own_input)
                && self
                    .plan
                    .unit(root)
                    .is_some_and(|unit| origin_matches_unit(unit, origin))
            {
                // A descendant may know the origin when the root report only
                // contains direct inputs. Prefer the root's own report, then
                // the lexically first claimant rather than traversal order.
                let hint = origin_hints.entry(root).or_insert((name, origin));
                if name < hint.0 {
                    *hint = (name, origin);
                }
            }
            let direct_dependencies = cause.direct.iter().filter_map(|direct| match direct {
                YoctoDirectCause::Dependency { unit } => Some(unit),
                _ => None,
            });
            for dependency in direct_dependencies.chain(cause.reported_root) {
                if let Some((&name, cause)) = self.causes.get_key_value(dependency)
                    && seen.insert(name)
                {
                    pending.push((name, cause));
                }
            }
        }
        for (root, origin) in &mut reason.roots {
            if let Some(&(_, hint)) = origin_hints.get(root) {
                origin.get_or_insert(hint);
            }
        }
        Some(reason)
    }
}

/// Analyzes the plan against history already scoped to its repository and arch.
///
/// Histories and rebuild requests use the full unit name, including flavor.
/// Missing sstate does not affect the decision. Rebuild requests bypass a
/// matching failure hold but cannot bypass a skipped or blocked prerequisite.
#[must_use]
pub fn analyze<'a>(
    plan: &'a ValidatedPlan,
    history: &BTreeMap<MultibuildName, History>,
    rebuild: &BTreeSet<MultibuildName>,
) -> Impact<'a> {
    let target_units: BTreeSet<_> = plan
        .targets()
        .values()
        .filter_map(|target| match target {
            TargetResolution::Unit(unit) => Some(unit),
            TargetResolution::Skipped(_) => None,
        })
        .collect();
    let mut impact = Impact {
        plan,
        changed: Vec::new(),
        changed_targets: Vec::new(),
        roots: Vec::new(),
        forced: BTreeSet::new(),
        states: BTreeMap::new(),
        causes: BTreeMap::new(),
    };
    let absent_history = History::default();
    for unit in plan.topological() {
        let name = &unit.unit;
        let force = rebuild.contains(name);
        let history = history.get(name).unwrap_or(&absent_history);
        let last_success = history.last_success.as_ref();
        let actual_success = history.actual_success.as_ref();
        let failed = history.failed.as_ref();
        let signature_action =
            signature_action(&unit.signature, last_success, actual_success, failed, force);
        let state = if unit.skip_reason.is_some() {
            UnitImpact::Skipped
        } else if signature_action == SignatureAction::Hold {
            UnitImpact::Held
        } else if unit.dependencies.iter().any(|dependency| {
            matches!(
                impact.state(dependency),
                Some(UnitImpact::Held | UnitImpact::Blocked | UnitImpact::Skipped)
            )
        }) {
            UnitImpact::Blocked
        } else if signature_action == SignatureAction::Reuse {
            UnitImpact::Unchanged
        } else {
            UnitImpact::Changed
        };
        impact.states.insert(name, state);
        if state != UnitImpact::Changed {
            continue;
        }

        impact.changed.push(name);
        if force {
            impact.forced.insert(name);
        }
        let is_target = matches!(unit.kind, YoctoPackageKind::Image | YoctoPackageKind::Sdk)
            && target_units.contains(name);
        if is_target {
            impact.changed_targets.push(name);
        }

        // A force-only rebuild is an execution request, not a new input change.
        if force
            && (last_success == Some(&unit.signature) || actual_success == Some(&unit.signature))
        {
            continue;
        }
        if let Some(cause) = Cause::from_unit(unit) {
            if cause.own_input && !is_target {
                impact.roots.push(name);
            }
            impact.causes.insert(name, cause);
        }
    }
    impact
}

fn origin_matches_unit(unit: &YoctoPlanUnit, origin: &YoctoChangeOrigin) -> bool {
    match origin {
        YoctoChangeOrigin::Autorev { pn, .. } => pn == &unit.pn,
        YoctoChangeOrigin::LayerCommit { layer, .. } => {
            layer == &unit.layer
                || unit.appends.iter().any(|append| &append.layer == layer)
                || unit.reason.as_ref().is_some_and(|cause| {
                    cause.direct.iter().any(|direct| {
                        matches!(direct, YoctoDirectCause::File { layer: source, .. } if source == layer)
                    })
                })
        }
    }
}

#[cfg(kani)]
mod verification {
    use super::{SignatureAction, signature_action};

    /// Signature values need only support equality; every combination of the
    /// three optional matches and the rebuild override is reachable.
    #[kani::proof]
    fn signature_rebuild_and_failure_hold() {
        let current: u8 = kani::any();
        let confirmed: Option<u8> = kani::any();
        let actual: Option<u8> = kani::any();
        let failed: Option<u8> = kani::any();
        let force: bool = kani::any();
        let action = signature_action(
            &current,
            confirmed.as_ref(),
            actual.as_ref(),
            failed.as_ref(),
            force,
        );
        assert_eq!(
            action == SignatureAction::Build,
            force
                || (failed != Some(current)
                    && confirmed != Some(current)
                    && actual != Some(current))
        );
        assert_eq!(
            action == SignatureAction::Hold,
            !force && failed == Some(current)
        );
    }
}
