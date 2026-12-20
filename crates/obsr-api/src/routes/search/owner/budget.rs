use axum::http::StatusCode;
use obsr_config::components::OwnerSearchLimits;

use crate::error::ApiError;

pub(super) struct OwnerBudget {
    fact_rows: u32,
    projects: u32,
    package_lookups: u32,
}

impl OwnerBudget {
    pub(super) fn new(limits: OwnerSearchLimits) -> Self {
        Self {
            fact_rows: limits.max_fact_rows.get(),
            projects: limits.max_projects.get(),
            package_lookups: limits.max_package_lookups.get(),
        }
    }

    pub(super) fn fact_rows_left(&self) -> u32 {
        self.fact_rows
    }

    pub(super) fn charge_facts(&mut self, count: usize) -> Result<(), ApiError> {
        charge(&mut self.fact_rows, count, "max_fact_rows")
    }

    pub(super) fn charge_project(&mut self) -> Result<(), ApiError> {
        charge(&mut self.projects, 1, "max_projects")
    }

    pub(super) fn charge_lookup(&mut self) -> Result<(), ApiError> {
        charge(&mut self.package_lookups, 1, "max_package_lookups")
    }
}

fn charge(remaining: &mut u32, count: usize, setting: &str) -> Result<(), ApiError> {
    let rest = u32::try_from(count)
        .ok()
        .and_then(|count| remaining.checked_sub(count));
    *remaining = rest.ok_or_else(|| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "search_results_exceed_configured_limit",
            format!(
                "Owner search exceeded api.owner_search.{setting}; narrow the query with project=, filter= or limit=."
            ),
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use axum::{body::to_bytes, response::IntoResponse};

    use super::*;

    #[tokio::test]
    async fn exact_limits_pass_and_the_next_unit_names_the_exceeded_budget() {
        let mut limits = OwnerSearchLimits::default();
        limits.max_fact_rows = NonZeroU32::MAX;
        limits.max_projects = NonZeroU32::MIN;
        limits.max_package_lookups = NonZeroU32::MIN;
        let mut budget = OwnerBudget::new(limits);
        budget.charge_facts(u32::MAX as usize).unwrap();
        budget.charge_facts(0).unwrap();
        budget.charge_project().unwrap();
        budget.charge_lookup().unwrap();

        for (error, setting) in [
            (budget.charge_facts(1).unwrap_err(), "max_fact_rows"),
            (budget.charge_project().unwrap_err(), "max_projects"),
            (budget.charge_lookup().unwrap_err(), "max_package_lookups"),
        ] {
            assert_eq!(error.status(), StatusCode::FORBIDDEN);
            assert_eq!(error.code(), "search_results_exceed_configured_limit");
            let body = to_bytes(error.into_response().into_body(), 1024)
                .await
                .unwrap();
            let summary = std::str::from_utf8(&body).unwrap();
            assert!(summary.contains(setting), "{summary}");
            assert!(summary.contains("project=, filter= or limit="), "{summary}");
        }
    }
}
