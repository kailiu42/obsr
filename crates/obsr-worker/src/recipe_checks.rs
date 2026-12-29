//! Only a protected acceptance record for the actual immutable native profile
//! can qualify an executor. The record is revocable while the worker is running.

use std::{fs::File, io::Read as _, os::unix::fs::MetadataExt as _, path::Path};

use anyhow::{Result, ensure};
use obsr_proto::recipe_check::RecipeCheckFormat;
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, de::DeserializeOwned};

use crate::Runtime;

pub(crate) const NATIVE_REQUIRED: &str =
    "recipe checks cannot be disabled on this route; use a qualified native executor";
const LIMIT: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acceptance {
    architecture: String,
    isolation: String,
    profile: String,
    image: String,
    capability: String,
    enabled_failure_run: String,
    disabled_success_run: String,
    enabled_success_run: String,
}

impl Acceptance {
    fn matches(&self, arch: &str, isolation: &str, profile: &str, image: &str) -> bool {
        let failed = &self.enabled_failure_run;
        let skipped = &self.disabled_success_run;
        let passed = &self.enabled_success_run;
        self.architecture == arch
            && self.isolation == isolation
            && self.profile == profile
            && self.image == image
            && self.capability == RecipeCheckFormat::Rpm.capability()
            && [failed, skipped, passed]
                .into_iter()
                .all(|id| !id.trim().is_empty())
            && failed != skipped
            && failed != passed
            && skipped != passed
    }

    fn matches_kvm(&self, arch: &str, selected: Option<&[u8; 32]>) -> bool {
        let pin = &self.profile;
        if pin.len() != 64
            || !pin
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        if let Some(selected) = selected {
            let mut encoded = [0; 64];
            if hex::encode_to_slice(selected, &mut encoded).is_err() || pin.as_bytes() != encoded {
                return false;
            }
        }
        self.matches(arch, "kvm", pin, pin)
    }
}

fn load(path: &Path) -> Result<Acceptance> {
    load_protected(path, LIMIT)
}

pub(crate) fn load_protected<T: DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.mode() & 0o022 == 0
            && (meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw()),
        "recipe check acceptance must be a protected regular file"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "recipe check acceptance is too large"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn accepted(runtime: &Runtime) -> bool {
    accepted_for(runtime, None)
}

/// Recheck the record against the project boot actually selected for a job.
pub(crate) fn accepted_native_boot(runtime: &Runtime, composition: &[u8; 32]) -> bool {
    accepted_for(runtime, Some(composition))
}

fn accepted_for(runtime: &Runtime, selected: Option<&[u8; 32]>) -> bool {
    let Some(path) = &runtime.config.recipe_check_acceptance else {
        return false;
    };
    let evidence = match load(path) {
        Ok(evidence) => evidence,
        Err(error) => {
            tracing::warn!(%error, "recipe check qualification unavailable");
            return false;
        }
    };
    let arch = &runtime.config.worker.hostarch;
    if let Some(kube) = &runtime.kube {
        return kube
            .recipe_check_profile()
            .is_some_and(|(isolation, profile, image)| {
                evidence.matches(arch, isolation, profile, image)
            });
    }
    runtime.native_kvm.is_some() && evidence.matches_kvm(arch, selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt as _};

    #[test]
    fn qualification_is_bound_to_route_and_can_be_revoked() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("checks.json");
        fs::write(
            &path,
            r#"{
            "architecture": "x86_64",
            "isolation": "kvm",
            "profile": "composition",
            "image": "composition",
            "capability": "recipe-check-v1:rpm",
            "enabled_failure_run": "f",
            "disabled_success_run": "s",
            "enabled_success_run": "p"
        }"#,
        )?;
        let mut evidence = load(&path)?;
        assert!(evidence.matches("x86_64", "kvm", "composition", "composition"));
        assert!(!evidence.matches("aarch64", "kvm", "composition", "composition"));
        assert!(!evidence.matches("x86_64", "kata", "composition", "composition"));
        assert!(!evidence.matches("x86_64", "kvm", "other-profile", "composition"));
        assert!(!evidence.matches("x86_64", "kvm", "composition", "other-image"));
        assert!(
            !evidence.matches_kvm("x86_64", None),
            "only canonical composition pins qualify"
        );
        let selected = [7; 32];
        let pin = hex::encode(selected);
        evidence.profile.clone_from(&pin);
        evidence.image.clone_from(&pin);
        assert!(evidence.matches_kvm("x86_64", None));
        assert!(evidence.matches_kvm("x86_64", Some(&selected)));
        assert!(!evidence.matches_kvm("x86_64", Some(&[8; 32])));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        assert!(load(&path).is_err());
        fs::remove_file(&path)?;
        assert!(load(&path).is_err());
        Ok(())
    }
}
