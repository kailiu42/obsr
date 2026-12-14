//! Bound each shard request to the members it pins before sending headers.

use std::{io, ops::Range};

use futures_util::{StreamExt, stream};
use obsr_backend::{BackendErrorKind, DownloadBody};
use obsr_db::build::{
    binaries::{BinaryRepository, PgBinaries},
    resolve_target,
};
use obsr_model::types::{FileName, MultibuildName, Prpa};
use sqlx::PgPool;
use url::form_urlencoded;

use super::archive;
use crate::{app::AppState, build::reads, error::ApiError, source::invalid};

// obsr-repostore/cpio_view.rs opens only its first 64 members under the
// initial read guard. Never rely on a subsequent lazy name resolution.
const PINNED_MEMBERS: usize = 64;
// Leave space for the shard base URL and encoded target in the HTTP URI.
const QUERY_BUDGET: usize = 32 * 1024;

#[derive(PartialEq, Eq)]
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
        let mut ranges = ranges.into_iter();
        let first = self
            .open_batch(
                state,
                target,
                &expected,
                ranges.next().expect("at least one batch"),
            )
            .await?;
        if ranges.len() == 0 {
            return Ok(first);
        }
        let rest = stream::try_unfold(
            (ranges, self, state.clone(), target.clone(), expected),
            |(mut ranges, selection, state, target, expected)| async move {
                let Some(range) = ranges.next() else {
                    return Ok(None);
                };
                let body = selection
                    .open_batch(&state, &target, &expected, range)
                    .await
                    .map_err(|error| io::Error::other(error.status().to_string()))?;
                Ok(Some((body, (ranges, selection, state, target, expected))))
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
        expected: &Generation,
        range: Range<usize>,
    ) -> Result<DownloadBody, ApiError> {
        let backend = reads(state)?;
        let body = match self {
            Self::Package { package, binaries } => {
                backend
                    .open_package_cpio(target, package, &binaries[range.clone()])
                    .await
            }
            Self::Repository { binaries, modules } => {
                backend
                    .open_repository_cpio(target, &binaries[range.clone()], modules)
                    .await
            }
        }
        .map_err(|error| match error.kind() {
            BackendErrorKind::InvalidInput => invalid("cpio"),
            _ => error.into(),
        })?;
        // No database connection is held during the GET. Before yielding any
        // bytes, check that the pinned batch still represents our selection.
        if !range.is_empty() && generation(&state.pool, target).await? != *expected {
            return Ok(match self {
                Self::Repository { binaries, .. } => archive::unavailable(&binaries[range]),
                Self::Package { binaries, .. } => archive::unavailable(&binaries[range]),
            });
        }
        Ok(body)
    }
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
