//! Check the arch acceptance gate without a live cluster.

mod lifecycle;

#[test]
fn arch_cannot_use_rpm_waivers_or_insecure_bootstrap() -> anyhow::Result<()> {
    lifecycle::check_bootstrap("arch")
}

#[test]
fn arch_auth_failure_is_fatal_even_with_default_pending_file() -> anyhow::Result<()> {
    lifecycle::check_auth_failure("arch", "arch.withdraw")
}
