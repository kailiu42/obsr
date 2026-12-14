//! Bound each shard request to the members it pins before sending headers.

use std::{collections::VecDeque, io, ops::Range};

use futures_util::{StreamExt, stream};
use obsr_backend::{BackendErrorKind, DownloadBody};
use obsr_db::build::{
    binaries::{BinaryRepository, PgBinaries},
    resolve_target,
};
use obsr_model::types::{FileName, MultibuildName, Prpa};
use sqlx::PgPool;
use url::form_urlencoded;

use super::{
    archive,
    revalidate::{self, Snapshot},
};
use crate::{app::AppState, auth::Principal, build::reads, error::ApiError, source::invalid};

// obsr-repostore/cpio_view.rs opens only its first 64 members under the
// initial read guard. Never rely on a subsequent lazy name resolution.
const PINNED_MEMBERS: usize = 64;
// Leave space for the shard base URL and encoded target in the HTTP URI.
const QUERY_BUDGET: usize = 32 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Generation {
    repository_id: i64,
    index: i64,
}

// Index updates, including producer replacements, advance full_generation
// in the same transaction. A recreated repository has a new id.
pub(super) async fn generation(pool: &PgPool, target: &Prpa) -> Result<Generation, ApiError> {
    let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
    let target = resolve_target(&mut conn, target)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    let index = PgBinaries
        .full_generation(&mut conn, &target)
        .await
        .map_err(ApiError::internal)?;
    Ok(Generation {
        repository_id: target.repository_id,
        index,
    })
}

pub(super) enum Selection {
    Package {
        package: MultibuildName,
        binaries: Vec<FileName>,
    },
    Repository {
        binaries: Vec<String>,
        modules: Vec<String>,
    },
}

impl Selection {
    pub(super) async fn open(
        mut self,
        state: &AppState,
        target: &Prpa,
        expected: Generation,
        principal: Principal,
        snapshot: Snapshot,
    ) -> Result<DownloadBody, ApiError> {
        let ranges = match &mut self {
            Self::Repository { binaries, modules } => batches(binaries, modules)?,
            Self::Package { binaries, .. } => {
                let ranges = batches(binaries, &[])?;
                if ranges.len() > 1 {
                    // A package shard sorts and deduplicates within each GET.
                    // Do it globally before splitting to retain those semantics.
                    binaries.sort_unstable();
                    binaries.dedup();
                    batches(binaries, &[])?
                } else {
                    ranges
                }
            }
        };
        let mut pending = Pending {
            selection: self,
            principal,
            snapshot,
            expected,
            ranges: ranges.into_iter(),
            retry: VecDeque::new(),
        };
        let first = pending
            .next(state, target)
            .await?
            .expect("at least one batch");
        if pending.ranges.len() == 0 && pending.retry.is_empty() {
            return Ok(first);
        }
        let rest = stream::try_unfold(
            (pending, state.clone(), target.clone()),
            |(mut pending, state, target)| async move {
                let body = pending
                    .next(&state, &target)
                    .await
                    .map_err(|error| io::Error::other(error.status().to_string()))?;
                Ok(body.map(|body| (body, (pending, state, target))))
            },
        );
        Ok(archive::merge(
            stream::once(async move { Ok(first) }).chain(rest),
        ))
    }

    async fn open_batch(
        &self,
        state: &AppState,
        target: &Prpa,
        range: Range<usize>,
    ) -> Result<DownloadBody, ApiError> {
        let backend = reads(state)?;
        match self {
            Self::Package { package, binaries } => {
                backend
                    .open_package_cpio(target, package, &binaries[range])
                    .await
            }
            Self::Repository { binaries, modules } => {
                backend
                    .open_repository_cpio(target, &binaries[range], modules)
                    .await
            }
        }
        .map_err(|error| match error.kind() {
            BackendErrorKind::InvalidInput => invalid("cpio"),
            _ => error.into(),
        })
    }

    fn unavailable(&self, range: Range<usize>) -> DownloadBody {
        match self {
            Self::Repository { binaries, .. } => archive::unavailable(&binaries[range]),
            Self::Package { binaries, .. } => archive::unavailable(&binaries[range]),
        }
    }

    fn name(&self, index: usize) -> &str {
        match self {
            Self::Repository { binaries, .. } => &binaries[index],
            Self::Package { binaries, .. } => binaries[index].as_str(),
        }
    }
}

struct Pending {
    selection: Selection,
    principal: Principal,
    snapshot: Snapshot,
    expected: Generation,
    ranges: std::vec::IntoIter<Range<usize>>,
    retry: VecDeque<(Range<usize>, Option<Generation>)>,
}

impl Pending {
    async fn next(
        &mut self,
        state: &AppState,
        target: &Prpa,
    ) -> Result<Option<DownloadBody>, ApiError> {
        loop {
            let (mut range, expected, retry) = match self.retry.pop_front() {
                Some((range, None)) => return Ok(Some(self.selection.unavailable(range))),
                Some((range, Some(current))) => (range, current, true),
                None => match self.ranges.next() {
                    Some(range) => (range, self.expected, false),
                    None => return Ok(None),
                },
            };
            let body = self
                .selection
                .open_batch(state, target, range.clone())
                .await?;
            if range.is_empty() {
                return Ok(Some(body));
            }
            let current = generation(&state.pool, target).await?;
            if current == expected {
                return Ok(Some(body));
            }
            // A -> B -> A can leave B pinned even if the directory now says A.
            drop(body);
            if retry || current.repository_id != expected.repository_id {
                return Ok(Some(self.selection.unavailable(range)));
            }
            // A single package GET normally delegates sorting and deduplication
            // to the shard. Do it here before splitting that GET into runs.
            if let Selection::Package { binaries, .. } = &mut self.selection
                && range == (0..binaries.len())
            {
                binaries.sort_unstable();
                binaries.dedup();
                range.end = binaries.len();
            }
            let refreshed = match revalidate::refresh(
                state,
                &self.principal,
                target,
                &self.selection,
                range.clone(),
            )
            .await
            {
                Ok(snapshot) => snapshot,
                Err(error) if error.status().is_client_error() => {
                    return Ok(Some(self.selection.unavailable(range)));
                }
                Err(error) => return Err(error),
            };
            self.retry = runs(range, current, |index| {
                self.snapshot
                    .unchanged(&refreshed, self.selection.name(index))
            });
        }
    }
}

fn runs(
    range: Range<usize>,
    current: Generation,
    allowed: impl Fn(usize) -> bool,
) -> VecDeque<(Range<usize>, Option<Generation>)> {
    let mut runs: VecDeque<(Range<usize>, Option<Generation>)> = VecDeque::new();
    for index in range {
        let generation = allowed(index).then_some(current);
        if let Some((run, previous)) = runs.back_mut()
            && *previous == generation
        {
            run.end += 1;
        } else {
            runs.push_back((index..index + 1, generation));
        }
    }
    runs
}

fn encoded_len(name: &str) -> usize {
    form_urlencoded::byte_serialize(name.as_bytes())
        .map(str::len)
        .sum()
}

fn batches(names: &[impl AsRef<str>], modules: &[String]) -> Result<Vec<Range<usize>>, ApiError> {
    let fixed = "?view=cpio".len()
        + modules
            .iter()
            .map(|name| "&module=".len() + encoded_len(name))
            .sum::<usize>();
    let budget = QUERY_BUDGET
        .checked_sub(fixed)
        .ok_or_else(|| invalid("module"))?;
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut used = 0;
    for (index, name) in names.iter().enumerate() {
        let len = "&binary=".len() + encoded_len(name.as_ref());
        if len > budget {
            return Err(invalid("binary"));
        }
        if index - start == PINNED_MEMBERS || used + len > budget {
            ranges.push(start..index);
            start = index;
            used = 0;
        }
        used += len;
    }
    // Only an unrestricted package request may arrive with an empty list.
    ranges.push(start..names.len());
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_runs_keep_batch_offsets_and_never_open_empty_selections() {
        let current = Generation {
            repository_id: 1,
            index: 2,
        };
        let runs = runs(64..70, current, |i| matches!(i, 65 | 66 | 68));
        let groups: Vec<_> = runs
            .into_iter()
            .map(|(range, generation)| (range, generation == Some(current)))
            .collect();
        assert_eq!(
            groups,
            [
                (64..65, false),
                (65..67, true),
                (67..68, false),
                (68..69, true),
                (69..70, false)
            ]
        );
    }

    #[test]
    fn budgeting_counts_percent_encoding_and_repeated_modules() {
        let names = vec!["+".repeat(200); 64];
        let modules = vec!["µ".repeat(500); 2];
        let ranges = batches(&names, &modules).expect("valid selectors");
        assert_eq!(ranges, [0..43, 43..64]);
        for range in ranges {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.append_pair("view", "cpio");
            for name in &names[range] {
                query.append_pair("binary", name);
            }
            for module in &modules {
                query.append_pair("module", module);
            }
            assert!(query.finish().len() < QUERY_BUDGET);
        }
        assert!(batches(&["+".repeat(QUERY_BUDGET / 3)], &[]).is_err());
        assert!(batches(&names, &["+".repeat(QUERY_BUDGET / 3)]).is_err());
    }
}
