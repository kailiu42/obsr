// SPDX-License-Identifier: GPL-2.0-or-later

//! Trusted initramfs entry point for a one-shot OBSR KVM guest.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    obsr_builder::runtime::run_guest(profile)
}

#[cfg(target_os = "linux")]
fn profile() -> anyhow::Result<obsr_builder::core::TrustedProfile> {
    use anyhow::{Context, ensure};
    use obsr_builder::core::TrustedProfile;
    use obsr_proto::builder::v1::IsolationClass;
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BootProfile {
        id: String,
        bootstrap_id: String,
        bootstrap_sha256: String,
        architecture: String,
    }

    let config = std::fs::read("/etc/obsr/profile.json").context("read signed KVM boot profile")?;
    let profile: BootProfile =
        serde_json::from_slice(&config).context("decode KVM boot profile")?;
    ensure!(
        !profile.id.is_empty() && !profile.bootstrap_id.is_empty(),
        "empty profile identifier"
    );
    let mut bootstrap_sha256 = [0; 32];
    hex::decode_to_slice(&profile.bootstrap_sha256, &mut bootstrap_sha256)
        .context("invalid boot profile bootstrap digest")?;
    Ok(TrustedProfile {
        id: profile.id,
        bootstrap_id: profile.bootstrap_id,
        bootstrap_sha256,
        isolation: IsolationClass::Kvm,
        architecture: profile.architecture,
    })
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("obsr-guest-agent requires Linux");
    std::process::ExitCode::FAILURE
}
