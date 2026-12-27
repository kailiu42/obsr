use anyhow::{Result, ensure};
use serde::Deserialize;

const PACKAGE: &str = "obsr-precise-leaf";
const SDK_OUTPUT: &str = "obsr-yocto-sdk-ok";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upgrade {
    format: String,
    guest_arch: String,
    package: String,
    pub(super) baseline_image_sha256: String,
    pub(super) new_sdk_sha256: String,
    pub(super) feed_index_sha256: String,
    before: Installed,
    after: Installed,
    sdk: SdkRun,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    boot_id: String,
    version: String,
    marker: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SdkRun {
    boot_id: String,
    compiler: String,
    target: String,
    sysroot: String,
    elf_class: String,
    elf_machine: String,
    executable_sha256: String,
    guest_executable_sha256: String,
    output: String,
}

impl Upgrade {
    pub(super) fn versions(&self) -> (&str, &str) {
        (&self.before.version, &self.after.version)
    }

    pub(super) fn verify(&self, format: &str, arch: &str) -> Result<()> {
        ensure!(
            matches!(format, "rpm" | "ipk") && self.format == format,
            "wrong upgrade package format"
        );
        ensure!(
            self.guest_arch == arch && self.package == PACKAGE,
            "upgrade did not observe the declared guest architecture and leaf package"
        );
        for digest in [
            &self.baseline_image_sha256,
            &self.new_sdk_sha256,
            &self.feed_index_sha256,
            &self.sdk.executable_sha256,
            &self.sdk.guest_executable_sha256,
        ] {
            ensure!(
                digest.len() == 64 && lower_hex(digest),
                "invalid E13 SHA-256"
            );
        }
        ensure!(
            boot_id(&self.before.boot_id)
                && self.before.boot_id == self.after.boot_id
                && self.before.boot_id == self.sdk.boot_id,
            "upgrade and SDK execution did not use the same guest boot"
        );
        let (before, after) = self.versions();
        ensure!(
            package_version(before, format) && package_version(after, format),
            "invalid installed package versions"
        );
        // The live native package managers only upgrade to a greater version.
        // The caller also binds both observed versions to the ordered E11 releases.
        ensure!(before != after, "installed package version did not move");
        ensure!(
            self.before.marker == "leaf=baseline" && self.after.marker == "leaf=changed",
            "wrong installed leaf marker before or after upgrade"
        );
        self.sdk.verify(arch)
    }
}

impl SdkRun {
    fn verify(&self, arch: &str) -> Result<()> {
        let machine = match arch {
            "x86_64" => "Advanced Micro Devices X86-64",
            "aarch64" => "AArch64",
            _ => anyhow::bail!("unsupported SDK target architecture {arch}"),
        };
        let mut target = self.target.split('-');
        ensure!(
            path_component(&self.target)
                && target.next() == Some(arch)
                && target.next().is_some_and(path_component)
                && target.next() == Some("linux"),
            "SDK compiler target does not match the guest architecture"
        );
        let mut compiler = self.compiler.split('/');
        ensure!(
            compiler.next() == Some("sysroots")
                && compiler.next().is_some_and(path_component)
                && compiler.next() == Some("usr")
                && compiler.next() == Some("bin")
                && compiler.next() == Some(self.target.as_str())
                && compiler.next().and_then(|name| name.strip_suffix("-gcc"))
                    == Some(self.target.as_str())
                && compiler.next().is_none(),
            "compiler is not GCC from the installed Yocto SDK"
        );
        ensure!(
            self.sysroot
                .strip_prefix("sysroots/")
                .is_some_and(path_component),
            "compiler did not use a target sysroot from the installed Yocto SDK"
        );
        ensure!(
            self.elf_class == "ELF64" && self.elf_machine == machine,
            "SDK executable has the wrong ELF architecture"
        );
        ensure!(
            self.executable_sha256 == self.guest_executable_sha256 && self.output == SDK_OUTPUT,
            "guest did not run the SDK executable and return the fixture output"
        );
        Ok(())
    }
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn boot_id(value: &str) -> bool {
    let mut parts = value.split('-');
    [8, 4, 4, 4, 12].into_iter().all(|len| {
        parts
            .next()
            .is_some_and(|part| part.len() == len && lower_hex(part))
    }) && parts.next().is_none()
}

fn path_component(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

fn package_version(value: &str, format: &str) -> bool {
    let version = match value.split_once(':') {
        Some((epoch, version))
            if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) =>
        {
            version
        }
        None if format == "ipk" => value,
        _ => return false,
    };
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+_~^-".contains(&b))
        && (format == "ipk"
            || version
                .rsplit_once('-')
                .is_some_and(|(pv, pr)| !pv.is_empty() && !pr.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use sha2::{Digest as _, Sha256};
    use std::{fs, path::Path, process::Command};

    #[test]
    fn verified_native_index_digest_is_accepted_by_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let index = dir.path().join("index");
        let verifier =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("e2e/yocto/release/upgrade-index.sh");
        for (format, contents) in [
            ("rpm", "<repomd/>"),
            ("ipk", "Package: obsr-precise-leaf\n"),
        ] {
            fs::write(&index, contents)?;
            let expected = crate::checksum::lowercase_hex(&Sha256::digest(contents));
            let observe = |pin: &str| {
                Command::new("sh")
                    .args([
                        "-c",
                        ". \"$1\"; verified_index_sha256 \"$2\" \"$3\"",
                        "guest",
                    ])
                    .arg(&verifier)
                    .arg(&index)
                    .arg(pin)
                    .output()
            };
            let output = observe(&expected)?;
            assert!(output.status.success());
            let mut upgrade = capture();
            upgrade.format = format.into();
            upgrade.feed_index_sha256 = String::from_utf8(output.stdout)?
                .strip_suffix('\n')
                .context("expected exactly one digest line from the guest")?
                .to_owned();
            assert_eq!(upgrade.feed_index_sha256, expected);
            upgrade.verify(format, "x86_64")?;
            let mismatch = observe(&"0".repeat(64))?;
            assert!(!mismatch.status.success() && mismatch.stdout.is_empty());
        }
        Ok(())
    }

    fn capture() -> Upgrade {
        let boot_id = "409bf798-6725-45da-a528-e61e8312a256";
        Upgrade {
            format: "rpm".into(),
            guest_arch: "x86_64".into(),
            package: PACKAGE.into(),
            baseline_image_sha256: "1".repeat(64),
            new_sdk_sha256: "2".repeat(64),
            feed_index_sha256: "3".repeat(64),
            before: Installed {
                boot_id: boot_id.into(),
                version: "0:1.0-r0".into(),
                marker: "leaf=baseline".into(),
            },
            after: Installed {
                boot_id: boot_id.into(),
                version: "0:1.0-r1".into(),
                marker: "leaf=changed".into(),
            },
            sdk: SdkRun {
                boot_id: boot_id.into(),
                compiler:
                    "sysroots/x86_64-pokysdk-linux/usr/bin/x86_64-poky-linux/x86_64-poky-linux-gcc"
                        .into(),
                target: "x86_64-poky-linux".into(),
                sysroot: "sysroots/core2-64-poky-linux".into(),
                elf_class: "ELF64".into(),
                elf_machine: "Advanced Micro Devices X86-64".into(),
                executable_sha256: "4".repeat(64),
                guest_executable_sha256: "4".repeat(64),
                output: SDK_OUTPUT.into(),
            },
        }
    }

    #[test]
    fn changed_marker_without_installed_version_movement_is_not_an_upgrade() -> Result<()> {
        let mut upgrade = capture();
        upgrade.verify("rpm", "x86_64")?;
        upgrade.after.version.clone_from(&upgrade.before.version);
        let err = upgrade
            .verify("rpm", "x86_64")
            .expect_err("expected version regression");
        assert!(err.to_string().contains("version did not move"));
        Ok(())
    }

    #[test]
    fn host_compiler_is_rejected_even_when_its_elf_architecture_matches() -> Result<()> {
        let mut upgrade = capture();
        upgrade.verify("rpm", "x86_64")?;
        upgrade.sdk.compiler = "/usr/bin/gcc".into();
        let err = upgrade
            .verify("rpm", "x86_64")
            .expect_err("expected compiler regression");
        assert!(
            err.to_string()
                .contains("not GCC from the installed Yocto SDK")
        );
        Ok(())
    }
}
