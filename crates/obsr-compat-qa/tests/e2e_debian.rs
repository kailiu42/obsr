//! Check the debian acceptance gate without a live cluster.

mod lifecycle;

#[test]
fn debian_cannot_use_rpm_waivers_or_insecure_bootstrap() -> anyhow::Result<()> {
    lifecycle::check_bootstrap("debian")
}

#[test]
fn debian_auth_failure_is_fatal_even_with_default_pending_file() -> anyhow::Result<()> {
    lifecycle::check_auth_failure("debian", "debian.restrict")
}
