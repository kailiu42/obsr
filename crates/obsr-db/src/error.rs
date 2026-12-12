//! PostgreSQL error classification shared by repositories and transaction callers.

use std::borrow::Cow;

pub(crate) fn sqlstate(error: &sqlx::Error) -> Option<Cow<'_, str>> {
    error.as_database_error()?.code()
}

pub(crate) fn constraint(error: &sqlx::Error) -> Option<&str> {
    error.as_database_error()?.constraint()
}

/// Returns whether PostgreSQL aborted a transaction due to serialization or deadlock.
///
/// Retry the entire transaction, not an individual statement inside it.
#[must_use]
pub fn is_retryable(error: &sqlx::Error) -> bool {
    matches!(sqlstate(error).as_deref(), Some("40001" | "40P01"))
}
