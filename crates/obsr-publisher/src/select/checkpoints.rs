use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::prpa_state::{PackStatusSnapshot, PgPrpaState, PrpaState, PrpaStateRepository};
use obsr_db::publish::PublishInputs;
use obsr_model::types::{Arch, RepoStateCode, Sha256};
use sqlx::PgConnection;

use crate::policy::PublicationPolicy;
use crate::round::RoundInvalidated;

pub(super) struct Checkpoints {
    // None means no current completion, not a legacy RPM completion.
    pub(super) policy: Option<PublicationPolicy>,
    pub(super) ready: BTreeMap<Arch, Ready>,
    waiting: PublishInputs,
}

pub(super) struct Ready {
    pub(super) stamp: ReadyStamp,
    pub(super) status: PackStatusSnapshot,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ReadyStamp {
    pub(super) generation: i64,
    checked_at: i128,
}

struct Checkpoint<'a> {
    arch: &'a Arch,
    state: PrpaState,
    generation: Option<i64>,
    confirmed: bool,
}

impl Checkpoint<'_> {
    fn current_generation(&self) -> Option<i64> {
        self.generation.filter(|&generation| {
            self.confirmed
                && self.state.content.lastcheck.as_ref().is_none_or(|check| {
                    check
                        .get("published_generation")
                        .is_none_or(|value| value.as_i64() == Some(generation))
                })
        })
    }

    fn policy(&self, id: i64) -> Result<PublicationPolicy> {
        PublicationPolicy::from_lastcheck(self.state.content.lastcheck.as_ref())
            .with_context(|| format!("publication policy for {id}/{}", self.arch))
    }
}

// S1 uses the repository's publish flag to distinguish Finished from
// Unpublished. Package and download rules filter results from participants.
pub(super) fn participates(policy: &PublicationPolicy, arch: &Arch) -> bool {
    policy.architecture(arch).is_none_or(|rules| rules.publish)
}

impl Checkpoints {
    pub(super) async fn load(
        conn: &mut PgConnection,
        id: i64,
        arches: &[Arch],
        published_digest: Option<&Sha256>,
    ) -> Result<Self> {
        let mut checkpoints = Vec::with_capacity(arches.len());
        for arch in arches {
            let target = Target {
                repository_id: id,
                arch: arch.clone(),
            };
            let Some(state) = PgPrpaState.load(conn, &target).await? else {
                continue;
            };
            let generation = if state.content.state == RepoStateCode::Finished {
                Some(PgBinaries.full_generation(conn, &target).await?)
            } else {
                None
            };
            let pending = state
                .content
                .lastcheck
                .as_ref()
                .is_some_and(|check| check["publication_pending"] == true);
            let confirmed = !state.content.dirty && !pending;
            checkpoints.push(Checkpoint {
                arch,
                state,
                generation,
                confirmed,
            });
        }

        // Finished checkpoints vote before any policy can exclude an architecture.
        // Historical lastchecks are not an archive of the served policy.
        let mut votes = checkpoints
            .iter()
            .filter(|check| check.current_generation().is_some());
        let Some(first) = votes.next() else {
            let mut waiting = PublishInputs::new();
            for check in checkpoints {
                // Validate retained data without promoting it to a vote.
                check.policy(id)?;
                if let Some(generation) = check.generation {
                    waiting.insert(check.arch.clone(), generation);
                }
            }
            return Ok(Self {
                policy: None,
                ready: BTreeMap::new(),
                waiting,
            });
        };
        let policy = first.policy(id)?;
        for vote in votes {
            ensure!(
                policy == vote.policy(id)?,
                RoundInvalidated("architectures disagree on publication policy")
            );
        }
        policy.validate_architectures(arches)?;
        ensure!(
            published_digest.is_none() || policy.digest().is_some(),
            RoundInvalidated("versioned snapshot requires a versioned checkpoint")
        );

        let mut ready = BTreeMap::new();
        let mut waiting = PublishInputs::new();
        let mut unfinished = false;
        for check in checkpoints {
            let arch = check.arch;
            if !participates(&policy, arch) {
                continue;
            }
            let current_generation = check.current_generation();
            ensure!(
                current_generation.is_some()
                    || check.state.content.state == RepoStateCode::Unpublished
                    || policy == check.policy(id)?,
                RoundInvalidated("architectures disagree on publication policy")
            );
            ensure!(
                policy.digest().is_none() || check.confirmed,
                RoundInvalidated("publication policy checkpoint is not current")
            );
            if let Some(generation) = current_generation {
                ready.insert(
                    arch.clone(),
                    Ready {
                        stamp: ReadyStamp {
                            generation,
                            checked_at: check.state.checked_at.unix_timestamp_nanos(),
                        },
                        status: check.state.content.packstatus,
                    },
                );
            } else if let Some(generation) = check.generation {
                waiting.insert(arch.clone(), generation);
            } else {
                unfinished = true;
            }
        }
        if policy.digest().is_some() {
            ensure!(
                waiting.is_empty(),
                RoundInvalidated("publication policy checkpoint is not current")
            );
            ensure!(
                policy.digest() == published_digest || !unfinished,
                RoundInvalidated("policy change requires finished architecture checkpoints")
            );
        }
        Ok(Self {
            policy: Some(policy),
            ready,
            waiting,
        })
    }

    pub(super) fn needed(
        &self,
        id: i64,
        arches: &[Arch],
        inputs: &PublishInputs,
        published_digest: Option<&Sha256>,
    ) -> Result<bool> {
        let Some(policy) = &self.policy else {
            // A dirty Finished checkpoint can still owe a retry. Broken and
            // Building rely on the scheduler's next completion event.
            ensure!(
                self.waiting.is_empty(),
                "waiting for scheduler checkpoint for repository {id}"
            );
            return Ok(false);
        };
        if policy.digest() != published_digest
            || inputs
                .keys()
                .any(|arch| !arches.contains(arch) || !participates(policy, arch))
            || self
                .ready
                .iter()
                .any(|(arch, value)| inputs.get(arch).is_none_or(|&g| g < value.stamp.generation))
        {
            return Ok(true);
        }

        // A dirty notification need not result in another repo.finished event.
        // Keep the outstanding task until we know what the scheduler decided.
        ensure!(
            !self
                .waiting
                .iter()
                .any(|(arch, &generation)| inputs.get(arch).is_none_or(|&g| g <= generation)),
            "waiting for scheduler checkpoint for repository {id}"
        );
        Ok(false)
    }
}
