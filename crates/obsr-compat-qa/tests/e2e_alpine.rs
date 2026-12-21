//! The Alpine acceptance gate must fail closed even without a live cluster.

mod lifecycle;

#[test]
fn alpine_cannot_use_rpm_waivers_or_insecure_bootstrap() -> anyhow::Result<()> {
    lifecycle::check_bootstrap("alpine")
}

#[test]
fn alpine_auth_failure_does_not_run_build_or_install_steps() -> anyhow::Result<()> {
    lifecycle::check_auth_failure("alpine", "alpine.withdraw")
}
