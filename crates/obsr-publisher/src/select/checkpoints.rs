use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use obsr_db::build::Target;
use obsr_db::build::binaries::{BinaryRepository, PgBinaries};
use obsr_db::build::prpa_state::{PackStatusSnapshot, PgPrpaState, PrpaStateRepository};
use obsr_db::publish::PublishInputs;
use obsr_model::types::{Arch, RepoStateCode, Sha256};
use sqlx::PgConnection;

use crate::policy::PublicationPolicy;
use crate::round::RoundInvalidated;

pub(super) struct Checkpoints {
    pub(super) policy: PublicationPolicy,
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

impl Checkpoints {
    pub(super) async fn load(
        conn: &mut PgConnection,
        id: i64,
        arches: &[Arch],
        published_digest: Option<&Sha256>,
    ) -> Result<Self> {
        let mut policy = None;
        let mut ready = BTreeMap::new();
        let mut waiting = PublishInputs::new();
        let mut unconfirmed = false;
        let mut unfinished = false;
        for arch in arches {
            let target = Target {
                repository_id: id,
                arch: arch.clone(),
            };
            let Some(state) = PgPrpaState.load(conn, &target).await? else {
                continue;
            };
            let content = state.content;
            let next = PublicationPolicy::from_lastcheck(content.lastcheck.as_ref())
                .with_context(|| format!("publication policy for {id}/{arch}"))?;
            if let Some(previous) = &policy {
                ensure!(
                    previous == &next,
                    RoundInvalidated("architectures disagree on publication policy")
                );
            } else {
                next.validate_architectures(arches)?;
                policy = Some(next);
            }

            let pending = content
                .lastcheck
                .as_ref()
                .is_some_and(|check| check["publication_pending"] == true);
            unconfirmed |= content.dirty || pending;
            if content.state != RepoStateCode::Finished {
                unfinished = true;
                continue;
            }
            let generation = PgBinaries.full_generation(conn, &target).await?;
            let current = !content.dirty
                && !pending
                && content.lastcheck.as_ref().is_none_or(|check| {
                    check
                        .get("published_generation")
                        .is_none_or(|value| value.as_i64() == Some(generation))
                });
            if current {
                ready.insert(
                    arch.clone(),
                    Ready {
                        stamp: ReadyStamp {
                            generation,
                            checked_at: state.checked_at.unix_timestamp_nanos(),
                        },
                        status: content.packstatus,
                    },
                );
            } else {
                waiting.insert(arch.clone(), generation);
            }
        }
        let policy = policy.unwrap_or_default();
        ensure!(
            published_digest.is_none() || policy.digest().is_some(),
            RoundInvalidated("versioned snapshot requires a versioned checkpoint")
        );
        if policy.digest().is_some() {
            ensure!(
                !unconfirmed && waiting.is_empty(),
                RoundInvalidated("publication policy checkpoint is not current")
            );
            ensure!(
                policy.digest() == published_digest || !unfinished,
                RoundInvalidated("policy change requires finished architecture checkpoints")
            );
        }
        Ok(Self {
            policy,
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
        if self.policy.digest() != published_digest
            || inputs.keys().any(|arch| !arches.contains(arch))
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
