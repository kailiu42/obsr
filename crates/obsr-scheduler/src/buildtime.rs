//! RPM inputs for the supported offline Leap buildtime services.

use std::sync::LazyLock;

use obsr_model::{
    service::ServiceMode,
    types::Sha256,
    xml::{BuildInfo, Services, ServicesError},
};

pub(super) fn rpm_pin_annotation(digest: &Sha256) -> String {
    // Dispatcher validates the pin before offering the job and again when
    // resolving the inputs; only the worker-facing copy omits the annotation.
    format!("obsr-buildtime-rpm-sha256:{digest}")
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Selected {
    tar: bool,
    recompress: bool,
}

impl Selected {
    pub(super) fn is_empty(self) -> bool {
        !self.tar && !self.recompress
    }

    pub(super) fn parse(xml: &[u8]) -> Result<Self, ServicesError> {
        let mut selected = Self::default();
        for step in Services::parse(xml)?.plan().steps() {
            if step.mode == ServiceMode::BuildTime {
                match step.name.as_str() {
                    "tar" => selected.tar = true,
                    "recompress" => selected.recompress = true,
                    _ => {}
                }
            }
        }
        Ok(selected)
    }

    pub(super) fn roots(self) -> impl Iterator<Item = &'static str> {
        // Besides the declared Requires, include locale, obscpio extraction,
        // the tar executable checked by TarSCM, and recompress shell tools.
        const TAR: &[&str] = &["obs-service-tar", "cpio", "glibc", "tar"];
        const RECOMPRESS: &[&str] = &[
            "obs-service-recompress",
            "bash",
            "coreutils",
            "diffutils",
            "tar",
            "gzip",
            "bzip2",
            "xz",
            "zstd",
        ];
        self.tar
            .then_some(TAR)
            .into_iter()
            .chain(self.recompress.then_some(RECOMPRESS))
            .flatten()
            .copied()
    }

    pub(super) fn check_assignment<'a>(
        self,
        info: &mut BuildInfo,
        digest: impl Fn(&str) -> Option<&'a Sha256>,
    ) -> Result<(), String> {
        let pins = LEAP_RPMS.as_ref().map_err(Clone::clone)?;
        for pin in pins {
            if !(self.tar && pin.selected.tar || self.recompress && pin.selected.recompress) {
                continue;
            }
            let name = pin.name;
            let dep = info
                .build_dependencies
                .iter_mut()
                .find(|dep| dep.name.as_deref() == Some(name))
                .ok_or_else(|| format!("missing buildtime RPM {name}"))?;
            if dep.noinstall == Some(true) {
                return Err(format!("buildtime RPM {name} is not installable"));
            }
            if dep.project.as_ref().map(|project| project.as_str()) != Some(pin.project)
                || dep.repository.as_ref().map(|repo| repo.as_str()) != Some("standard")
                || dep.repoarch.as_ref().map(|arch| arch.as_str()) != Some("x86_64")
            {
                return Err(format!(
                    "buildtime RPM {name} must come from {}/standard/x86_64",
                    pin.project
                ));
            }
            let stored = digest(name)
                .filter(|_| dep.binary.is_some())
                .ok_or_else(|| format!("buildtime RPM {name} has no pinned binary"))?;
            if stored.as_str() != pin.sha256 {
                return Err(format!("buildtime RPM {name} has a SHA-256 mismatch"));
            }
            dep.annotation
                .get_or_insert_with(|| rpm_pin_annotation(stored));
        }
        Ok(())
    }
}

struct RpmPin {
    name: &'static str,
    project: &'static str,
    sha256: &'static str,
    selected: Selected,
}

// The same lock is used by the offline buildroot check and repository import.
static LEAP_RPMS: LazyLock<Result<Vec<RpmPin>, String>> = LazyLock::new(|| {
    include_str!("../tests/data/buildtime_rpms/rpms.lock")
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut fields = line.split_ascii_whitespace();
            let (
                Some(project),
                Some("bootstrap" | "service" | "runtime"),
                Some(membership),
                Some(sha256),
                Some(name),
            ) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            )
            else {
                return Some(Err(format!(
                    "invalid Leap buildtime RPM lock row {}",
                    index + 1
                )));
            };
            if !matches!(project, "SUSE:SLFO:1.2" | "openSUSE:Backports:SLE-16.0") {
                return Some(Err(format!(
                    "unknown buildtime RPM origin for {name}: {project}"
                )));
            }
            let selected = match membership {
                "both" => Selected {
                    tar: true,
                    recompress: true,
                },
                "tar" => Selected {
                    tar: true,
                    recompress: false,
                },
                "recompress" => Selected {
                    tar: false,
                    recompress: true,
                },
                _ => {
                    return Some(Err(format!(
                        "unknown buildtime RPM service for {name}: {membership}"
                    )));
                }
            };
            Some(Ok(RpmPin {
                name,
                project,
                sha256,
                selected,
            }))
        })
        .collect()
});
