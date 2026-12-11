//! PostgreSQL error classification shared by repositories and transaction callers.

pub(crate) fn constraint(error: &sqlx::Error) -> Option<&str> {
    error.as_database_error()?.constraint()
}

/// Returns whether PostgreSQL aborted a transaction due to serialization or deadlock.
///
/// Retry the entire transaction, not an individual statement inside it.
#[must_use]
pub fn is_retryable(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| matches!(db.code().as_deref(), Some("40001" | "40P01")))
}
