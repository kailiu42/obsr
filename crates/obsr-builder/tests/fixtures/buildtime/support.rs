// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    borrow::Cow,
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, anyhow, ensure};
use obsr_proto::builder::v1::{
    Blob, BuildInputs, BuildSpec, Dependency, DependencyFlags, ExecutionProfile, InputOrigin,
    InputOriginKind, Nevra, Source,
};
use sha2::{Digest, Sha256};

use super::fixture::{ARCH, Fixture};

const LOCK: &str = include_str!("rpms.lock");
const PACKAGE: &str = "obsr-buildtime-fixture";
const RECIPE: &str = "fixture.spec";
pub(super) const BINARY: &str = "obsr-buildtime-fixture-1.2-1.noarch.rpm";
pub(super) const SOURCE_RPM: &str = "obsr-buildtime-fixture-1.2-1.src.rpm";
pub(super) const MISSING_TAR: &str = "missing build-time service tool /usr/lib/obs/service/tar";

#[derive(Clone, Copy, Debug)]
pub(super) enum Case {
    Zstd,
    Xz,
    Gzip,
}

#[derive(Clone, Copy)]
pub(super) enum Tools {
    Installed,
    Absent,
}

impl Case {
    fn extension(self) -> &'static str {
        match self {
            Self::Zstd => "zst",
            Self::Xz => "xz",
            Self::Gzip => "gz",
        }
    }

    pub(super) fn spec(
        self,
        fixture: &mut Fixture,
        run_id: &str,
        profile: ExecutionProfile,
        tools: Tools,
    ) -> Result<BuildSpec> {
        let cache =
            PathBuf::from(env::var_os("OBSR_BUILDTIME_FIXTURE").context(
                "run tests/fixtures/buildtime/prepare.sh and set OBSR_BUILDTIME_FIXTURE",
            )?);
        let sources = cache.join(self.extension());
        let recipe_path = sources.join(RECIPE);
        let recipe = fs::read_to_string(&recipe_path)
            .with_context(|| format!("read {}", recipe_path.display()))?;
        let mut spec = fixture.spec(run_id, profile, true, |_| Cow::Owned(recipe))?;
        let old_recipe = std::mem::replace(&mut spec.recipe, RECIPE.into());
        spec.target.as_mut().context("fixture target")?.package = PACKAGE.into();
        let inputs = spec.inputs.as_mut().context("fixture inputs")?;
        let recipe = inputs
            .sources
            .as_mut()
            .context("fixture sources")?
            .entries
            .iter_mut()
            .find(|source| source.name == old_recipe)
            .context("fixture recipe")?;
        recipe.name = RECIPE.into();

        let mut disk = OpenOptions::new()
            .append(true)
            .open(fixture.work.path().join("objects"))?;
        for name in ["_service", "fixture.obsinfo", "fixture-1.2.obscpio"] {
            let object_id = append(inputs, &mut disk, &sources.join(name), None)?;
            inputs
                .sources
                .as_mut()
                .context("fixture sources")?
                .entries
                .push(Source {
                    object_id,
                    name: name.into(),
                    ..Default::default()
                });
        }

        if matches!(tools, Tools::Installed) {
            for row in LOCK.lines() {
                let mut fields = row.split_ascii_whitespace();
                let [
                    Some(digest),
                    Some(name),
                    Some(epoch),
                    Some(version),
                    Some(release),
                    Some(arch),
                    None,
                ] = std::array::from_fn(|_| fields.next())
                else {
                    return Err(anyhow!("malformed buildtime RPM lock: {row}"));
                };
                let filename = format!("{name}-{version}-{release}.{arch}.rpm");
                let dependencies = inputs
                    .dependencies
                    .as_ref()
                    .context("fixture dependencies")?;
                if let Some(existing) = dependencies
                    .entries
                    .iter()
                    .find(|dep| dep.nevra.as_ref().is_some_and(|nevra| nevra.name == name))
                {
                    ensure!(
                        existing.binary.as_deref() == Some(&filename),
                        "buildtime fixture package does not match the base lock: {filename}"
                    );
                    continue;
                }
                let object_id = append(inputs, &mut disk, &cache.join(&filename), Some(digest))?;
                inputs
                    .dependencies
                    .as_mut()
                    .context("fixture dependencies")?
                    .entries
                    .push(Dependency {
                        object_id,
                        nevra: Some(Nevra {
                            name: name.into(),
                            epoch: (epoch != "-").then(|| epoch.into()),
                            version: Some(version.into()),
                            release: Some(release.into()),
                            arch: Some(arch.into()),
                        }),
                        binary: Some(filename),
                        origin: Some(InputOrigin {
                            kind: InputOriginKind::PublicObs.into(),
                            project: Some("openSUSE:Leap:16.0".into()),
                            repository: Some("standard".into()),
                            repository_arch: Some(ARCH.into()),
                            ..Default::default()
                        }),
                        flags: Some(DependencyFlags::default()),
                        ..Default::default()
                    });
            }
        }
        Ok(spec)
    }

    pub(super) fn verify(self, binary: &Path, srpm: &Path) -> Result<Vec<u8>> {
        let verifier = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../obsr-builder/tests/fixtures/buildtime/verify.sh");
        let result = Command::new("bash")
            .arg(verifier)
            .arg(self.extension())
            .arg(binary)
            .arg(srpm)
            .env("LC_ALL", "C")
            .output()
            .context("launch offline RPM inspection")?;
        ensure!(
            result.status.success(),
            "{self:?} RPM inspection failed ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        let signature: &[u8] = match self {
            Self::Zstd => b"\x28\xb5\x2f\xfd",
            Self::Xz => b"\xfd7zXZ\0",
            Self::Gzip => b"\x1f\x8b",
        };
        ensure!(
            result.stdout.starts_with(signature),
            "{self:?} SRPM source has the wrong compression header"
        );
        Ok(result.stdout)
    }
}

pub(super) fn verify_replay(mut build: impl FnMut(Case) -> Result<Vec<u8>>) -> Result<()> {
    for case in [Case::Zstd, Case::Xz, Case::Gzip] {
        let first = build(case).with_context(|| format!("{case:?} first clean build"))?;
        let second = build(case).with_context(|| format!("{case:?} second clean build"))?;
        ensure!(
            first == second,
            "{case:?} generated archive differs across clean builds"
        );
    }
    Ok(())
}

fn append(
    inputs: &mut BuildInputs,
    disk: &mut File,
    path: &Path,
    pinned: Option<&str>,
) -> Result<u64> {
    let mut input = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let (id, disk_offset) = inputs.objects.last().map_or((1, 0), |blob| {
        (blob.id + 1, blob.disk_offset + blob.size_bytes)
    });
    let mut hash = Sha256::new();
    let mut size_bytes = 0;
    let mut buf = [0; 64 * 1024];
    loop {
        let len = input.read(&mut buf)?;
        if len == 0 {
            break;
        }
        disk.write_all(&buf[..len])?;
        hash.update(&buf[..len]);
        size_bytes += len as u64;
    }
    let sha256 = hash.finalize();
    if let Some(pinned) = pinned {
        ensure!(
            hex::encode(sha256) == pinned,
            "bad digest for {}",
            path.display()
        );
    }
    inputs.objects.push(Blob {
        id,
        disk_offset,
        size_bytes,
        sha256: sha256.to_vec(),
    });
    Ok(id)
}
