//! Observe mode applies the wave decision to facts from legacy scheduling.
//! Its projections live only in the scheduler checkpoint, not the SCC ledger.

use super::*;
use obsr_model::scc::WaveLimit;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Shadow(BTreeMap<String, Round>);

#[derive(Deserialize, Serialize)]
struct Round {
    wave: u32,
    slots: BTreeMap<MultibuildName, Slot>,
    stop: Option<Stop>,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
enum Slot {
    #[default]
    Unused,
    Allowed,
    Attached(JobId),
    Settled,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
enum Stop {
    Stable,
    Failed,
    Limited,
}

struct Facts {
    gate: wave::MemberState,
    requested: bool,
    enqueued: Option<JobId>,
    running: Option<JobId>,
    settled: Option<(JobId, bool)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Observation {
    allowed: usize,
    suppressed: usize,
    limit: bool,
}

pub(super) fn evaluate(
    previous: Shadow,
    components: &[Component],
    result: &CheckResult,
    limit: WaveLimit,
    evaluation: &Evaluation<'_, '_>,
    changes: &BTreeMap<MultibuildName, Causes>,
    reset: bool,
) -> Shadow {
    let requested =
        |name: &MultibuildName| matches!(result.decisions.get(name), Some(Decision::Build(_)));
    let facts = |name: &MultibuildName| {
        let format = evaluation.expanded.format;
        let previous = evaluation.previous;
        let running = evaluation.current_jobs.get(name).map(|job| job.id);
        let (requested, gate) = match result.decisions.get(name) {
            Some(Decision::Build(_)) => (true, wave::MemberState::Unspent),
            Some(Decision::Status(status)) => (
                false,
                match status.code {
                    PackageCode::Scheduled => wave::MemberState::InFlight,
                    PackageCode::Succeeded => wave::MemberState::Unspent,
                    PackageCode::Unresolvable => wave::MemberState::Unresolved,
                    _ => wave::MemberState::Blocked,
                },
            ),
            _ => (false, wave::MemberState::Blocked),
        };
        // Only a legacy request that actually reached enqueue has both records.
        // A reserved or signing-blocked request must not consume a shadow slot.
        let enqueued = previous["queued_inputs"][name.as_str()]["job_id"]
            .as_i64()
            .filter(|_| previous["jobs"][name.as_str()].is_string())
            .map(JobId::new);
        let imported = evaluation
            .prepared
            .packages
            .get(name)
            .and_then(|package| package.verifymd5.as_ref().or(package.srcmd5.as_ref()))
            .and_then(|source| evaluation.metadata.imported_job(name, format, source))
            .and_then(|job| {
                let summary = evaluation.metadata.summaries.get(name)?;
                Some((
                    job.id,
                    !summary.is_fake && summary.consecutive_failures == 0,
                ))
            });
        let exhausted = exhaustion(previous, name, format.binary())
            .and_then(projection::exhausted_attempt)
            .map(|job| (job.id, false));
        Facts {
            gate,
            requested,
            enqueued,
            running,
            settled: exhausted.or(imported),
        }
    };
    let previous = if reset { Shadow::default() } else { previous };
    previous.check(
        components,
        u32::from(limit.get()),
        |component| {
            component
                .members
                .iter()
                .any(|name| changes.contains_key(name))
        },
        requested,
        facts,
        |component, wave, observation| {
            if observation.allowed != 0 {
                metrics::counter!("scc_runs_total", "mode" => "observe", "outcome" => "allow")
                    .increment(1);
            }
            if observation.limit {
                metrics::counter!("scc_runs_total", "mode" => "observe", "outcome" => "limit")
                    .increment(1);
            } else if observation.suppressed != 0 {
                metrics::counter!("scc_runs_total", "mode" => "observe", "outcome" => "suppress")
                    .increment(1);
            }
            tracing::debug!(
                target = %evaluation.prepared.target,
                component = %component.key,
                wave,
                wave_limit = limit.get(),
                allowed = observation.allowed,
                suppressed = observation.suppressed,
                limit = observation.limit,
                "counterfactual SCC check"
            );
        },
    )
}

impl Shadow {
    fn check(
        mut self,
        components: &[Component],
        limit: u32,
        changed: impl Fn(&Component) -> bool,
        requested: impl Fn(&MultibuildName) -> bool,
        facts: impl Fn(&MultibuildName) -> Facts,
        mut record: impl FnMut(&Component, u32, Observation),
    ) -> Self {
        let keys: BTreeSet<_> = components.iter().map(|component| &component.key).collect();
        // A split or merge inherits the highest overlapping wave and its
        // slots. Internal topology changes alone cannot mint new waves.
        let detached: BTreeMap<_, _> = self
            .0
            .iter()
            .filter(|(key, _)| !keys.contains(key))
            .flat_map(|(_, round)| {
                round
                    .slots
                    .iter()
                    .map(|(name, &slot)| (name.clone(), (round.wave, round.stop, slot)))
            })
            .collect();
        let mut next = BTreeMap::new();
        for component in components {
            let mut round = self.0.remove(&component.key);
            if changed(component) {
                round = None;
            } else if round.is_none() {
                round = Round::inherit(&component.members, &detached);
            }
            let mut round = match round {
                Some(round) => round,
                None if component.members.iter().any(&requested) => Round::new(&component.members),
                None => continue,
            };
            let observation = round.check(limit, &requested, &facts);
            if observation != Observation::default() {
                record(component, round.wave, observation);
            }
            next.insert(component.key.clone(), round);
        }
        Shadow(next)
    }
}

impl Round {
    fn new(names: &[MultibuildName]) -> Self {
        Self {
            wave: 1,
            slots: names
                .iter()
                .cloned()
                .map(|name| (name, Slot::Unused))
                .collect(),
            stop: None,
        }
    }

    fn inherit(
        names: &[MultibuildName],
        detached: &BTreeMap<MultibuildName, (u32, Option<Stop>, Slot)>,
    ) -> Option<Self> {
        let wave = names
            .iter()
            .filter_map(|name| detached.get(name).map(|state| state.0))
            .max()?;
        let mut round = Self::new(names);
        round.wave = wave;
        for (name, slot) in &mut round.slots {
            if let Some(&(prior_wave, stop, prior_slot)) = detached.get(name) {
                round.stop = round.stop.max(stop);
                if prior_wave == wave {
                    *slot = prior_slot;
                }
            }
        }
        Some(round)
    }

    fn check(
        &mut self,
        limit: u32,
        requested: &impl Fn(&MultibuildName) -> bool,
        facts: &impl Fn(&MultibuildName) -> Facts,
    ) -> Observation {
        if self.stop.is_some() {
            return Observation {
                suppressed: self.slots.keys().filter(|name| requested(name)).count(),
                ..Observation::default()
            };
        }
        let mut members: Vec<_> = self
            .slots
            .iter_mut()
            .map(|(name, slot)| slot.reconcile(facts(name)))
            .collect();
        let requested = members.iter().filter(|member| member.runnable).count();
        let mut decision = wave::decide(self.wave, limit, &members);
        if decision == wave::Decision::Advance {
            // Observe has no private solve or recheck of its own. Compare
            // this same legacy request against the newly opened shadow wave.
            self.wave += 1;
            for slot in self.slots.values_mut() {
                *slot = Slot::Unused;
            }
            for member in &mut members {
                if member.state == wave::MemberState::Spent {
                    member.state = wave::MemberState::Unspent;
                }
            }
            decision = wave::decide(self.wave, limit, &members);
        }
        let mut observation = Observation {
            suppressed: requested,
            ..Observation::default()
        };
        match decision {
            wave::Decision::Dispatch(indices) => {
                observation.allowed = indices.len();
                observation.suppressed -= observation.allowed;
                let mut allowed = indices.into_iter().peekable();
                for (index, slot) in self.slots.values_mut().enumerate() {
                    if allowed.next_if_eq(&index).is_some() {
                        *slot = Slot::Allowed;
                    }
                }
            }
            wave::Decision::Limit => {
                self.stop = Some(Stop::Limited);
                observation.limit = true;
            }
            wave::Decision::Failure => self.stop = Some(Stop::Failed),
            wave::Decision::Promote => self.stop = Some(Stop::Stable),
            wave::Decision::Advance | wave::Decision::Wait => {}
        }
        observation
    }
}

impl Slot {
    fn reconcile(&mut self, facts: Facts) -> wave::Member {
        if matches!(self, Slot::Allowed) {
            *self = facts.enqueued.map_or(Slot::Unused, Slot::Attached);
        }
        if let Slot::Attached(id) = *self {
            if let Some((_, succeeded)) = facts.settled.filter(|(settled, _)| *settled == id) {
                *self = if succeeded {
                    Slot::Settled
                } else {
                    Slot::Failed
                };
            } else if facts.running != Some(id) {
                *self = Slot::Unused;
            }
        }
        let state = match self {
            Slot::Attached(_) => wave::MemberState::InFlight,
            Slot::Failed => wave::MemberState::Failed,
            Slot::Settled if facts.gate == wave::MemberState::Unspent => wave::MemberState::Spent,
            _ => facts.gate,
        };
        wave::Member {
            state,
            runnable: facts.requested,
            actual_diff: None,
            seed_gap: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Evidence<'a> {
        dirty: &'a str,
        changed: Option<&'a str>,
        queued: Option<i64>,
        running: bool,
        settled: Option<i64>,
    }

    fn component(key: &str, names: &[&str]) -> Component {
        Component {
            key: key.into(),
            graph_hash: key.into(),
            members: names.iter().map(|name| name.parse().unwrap()).collect(),
        }
    }

    fn check(
        shadow: Shadow,
        components: &[Component],
        limit: u32,
        evidence: Evidence<'_>,
    ) -> (Shadow, Vec<(String, u32, Observation)>) {
        let mut observations = Vec::new();
        let shadow = shadow.check(
            components,
            limit,
            |component| {
                component
                    .members
                    .iter()
                    .any(|name| evidence.changed == Some(name.as_str()))
            },
            |name| name.as_str() == evidence.dirty,
            |name| {
                let seen = name.as_str() == evidence.dirty;
                Facts {
                    gate: wave::MemberState::Unspent,
                    requested: seen,
                    enqueued: evidence.queued.filter(|_| seen).map(JobId::new),
                    running: evidence
                        .queued
                        .filter(|_| seen && evidence.running)
                        .map(JobId::new),
                    settled: evidence
                        .settled
                        .filter(|_| seen)
                        .map(|id| (JobId::new(id), true)),
                }
            },
            |component, wave, outcome| observations.push((component.key.clone(), wave, outcome)),
        );
        (shadow, observations)
    }

    fn allow(key: &str, wave: u32) -> (String, u32, Observation) {
        (
            key.into(),
            wave,
            Observation {
                allowed: 1,
                ..Observation::default()
            },
        )
    }

    fn suppress(key: &str, wave: u32, limit: bool) -> (String, u32, Observation) {
        (
            key.into(),
            wave,
            Observation {
                allowed: 0,
                suppressed: 1,
                limit,
            },
        )
    }

    #[test]
    fn only_dirty_component_uses_budget_and_failover_preserves_wave() {
        let components = [
            component("dirty", &["a", "b"]),
            component("clean", &["c", "d"]),
        ];
        for limit in [1, 2] {
            let dirty = || Evidence {
                dirty: "a",
                ..Evidence::default()
            };
            let (shadow, choices) = check(Shadow::default(), &components, limit, dirty());
            assert_eq!(choices, [allow("dirty", 1)]);
            let shadow = serde_json::from_value(serde_json::to_value(shadow).unwrap()).unwrap();
            let (shadow, choices) = check(
                shadow,
                &components,
                limit,
                Evidence {
                    queued: Some(1),
                    settled: Some(1),
                    ..dirty()
                },
            );
            assert_eq!(
                choices,
                if limit == 1 {
                    [suppress("dirty", 1, true)]
                } else {
                    [allow("dirty", 2)]
                },
            );
            let (shadow, choices) = check(
                shadow,
                &components,
                limit,
                Evidence {
                    queued: Some(2),
                    running: true,
                    settled: Some(1),
                    ..dirty()
                },
            );
            assert_eq!(choices, [suppress("dirty", limit, false)]);
            let (shadow, choices) = check(
                shadow,
                &components,
                limit,
                Evidence {
                    settled: Some(2),
                    ..dirty()
                },
            );
            assert_eq!(choices, [suppress("dirty", limit, limit == 2)]);
            let (_, choices) = check(
                shadow,
                &components,
                limit,
                Evidence {
                    changed: Some("b"),
                    settled: Some(2),
                    ..dirty()
                },
            );
            assert_eq!(choices, [allow("dirty", 1)]);
        }
    }

    #[test]
    fn request_without_enqueue_cannot_witness_another_wave() {
        let components = [component("cycle", &["a", "b"])];
        let dirty = || Evidence {
            dirty: "a",
            ..Evidence::default()
        };
        let (shadow, _) = check(Shadow::default(), &components, 2, dirty());
        let (mut shadow, _) = check(
            shadow,
            &components,
            2,
            Evidence {
                queued: Some(1),
                settled: Some(1),
                ..dirty()
            },
        );
        for _ in 0..3 {
            let (next, choices) = check(
                shadow,
                &components,
                2,
                Evidence {
                    settled: Some(1),
                    ..dirty()
                },
            );
            assert_eq!(choices, [allow("cycle", 2)]);
            shadow = next;
        }
    }

    #[test]
    fn component_split_cannot_reopen_a_limited_member() {
        let whole = [component("whole", &["a", "b", "c", "d"])];
        let split = [
            component("left", &["a", "b"]),
            component("right", &["c", "d"]),
        ];
        let dirty = || Evidence {
            dirty: "a",
            ..Evidence::default()
        };
        let (shadow, _) = check(Shadow::default(), &whole, 1, dirty());
        let (shadow, _) = check(
            shadow,
            &whole,
            1,
            Evidence {
                queued: Some(1),
                settled: Some(1),
                ..dirty()
            },
        );
        let (_, choices) = check(shadow, &split, 1, dirty());
        assert_eq!(choices, [suppress("left", 1, false)]);
    }
}
