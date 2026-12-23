// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    borrow::Cow,
    env,
    fs::{self, File},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, anyhow, ensure};
use obsr_proto::builder::v1::{
    Blob, BootstrapList, BootstrapProfile, BuildInputs, BuildLimits, BuildOptions, BuildSpec,
    BuildTarget, BuildToolConfig, CheckKind, CheckPolicy, CheckRule, CheckSeverity, Dependency,
    DependencyFlags, DependencyList, ExecutionProfile, InputOrigin, InputOriginKind,
    InstallOrderBasis, InstallPlan, LocalIdentity, Nevra, RecipeFormat, Source, SourceList,
    StaticBudget, build_limits::Budget, build_spec::Identity,
};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

pub(super) const IMAGE: &str = "registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3";
pub(super) const LOCK: &str = include_str!("rpms.lock");
const INSPECTION_LOCK: &str = include_str!("inspection-rpms.lock");
const ATTRIBUTE_RECIPE: &str = include_str!("file-attributes.spec");
pub(super) const ATTRIBUTE_PACKAGE: &str = "obsr-file-attributes";
const ATTRIBUTE_SPEC: &str = "file-attributes.spec";
pub(super) const ARCH: &str = "x86_64";
pub(super) const BOOTSTRAP: &str = "leap16-rpm-v1";
pub(super) const MEMORY: u64 = 3 * 1024 * 1024 * 1024;
pub(super) const DISK: u64 = 1024 * 1024 * 1024;

struct LockedRpm<'a> {
    sha256: &'a str,
    name: &'a str,
    epoch: &'a str,
    version: &'a str,
    release: &'a str,
    arch: &'a str,
}

impl<'a> LockedRpm<'a> {
    fn filename(&self, arch: &str) -> String {
        format!("{}-{}-{}.{arch}.rpm", self.name, self.version, self.release)
    }

    fn parse(row: &'a str) -> Result<Self> {
        let mut fields = row.split_ascii_whitespace();
        let [
            Some(sha256),
            Some(name),
            Some(epoch),
            Some(version),
            Some(release),
            Some(arch),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            return Err(anyhow!("malformed lock row: {row}"));
        };
        Ok(Self {
            sha256,
            name,
            epoch,
            version,
            release,
            arch,
        })
    }
}

fn fixture_cache() -> Result<PathBuf> {
    Ok(PathBuf::from(
        env::var_os("OBSR_LEAP_PATCH_FIXTURE")
            .context("run tests/fixtures/leap_patch/prepare.sh and set OBSR_LEAP_PATCH_FIXTURE")?,
    ))
}

pub(super) struct Fixture {
    pub(super) work: TempDir,
    pub(super) binary: String,
    pub(super) source_rpm: String,
    store: File,
    inputs: BuildInputs,
    recipe: String,
    attributes: bool,
}

impl Fixture {
    pub(super) fn prepare(attributes: bool) -> Result<Self> {
        let cache = fixture_cache()?;
        let work = tempdir()?;
        let mut store = File::create(work.path().join("objects"))?;
        let mut inputs = BuildInputs {
            source_origin: Some(public_origin()),
            install: Some(InstallPlan {
                order_basis: InstallOrderBasis::PackageMetadata.into(),
                bootstrap_profile: Some(BootstrapProfile {
                    profile_id: BOOTSTRAP.into(),
                    sha256: Sha256::digest(LOCK).to_vec(),
                }),
                preinstall: Some(BootstrapList::default()),
                vminstall: Some(BootstrapList::default()),
                runscripts: Some(BootstrapList::default()),
            }),
            ..Default::default()
        };
        let mut deps = Vec::new();
        let mut source = None;
        for row in LOCK.lines() {
            let rpm = LockedRpm::parse(row)?;
            let filename = rpm.filename(rpm.arch);
            let path = cache.join(&filename);
            if rpm.arch == "src" {
                if attributes {
                    continue;
                }
                let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                ensure!(
                    hex::encode(Sha256::digest(&bytes)) == rpm.sha256,
                    "bad digest for {filename}"
                );
                fs::write(work.path().join(&filename), bytes)?;
                ensure!(
                    source.replace(rpm).is_none(),
                    "unexpected second source RPM"
                );
                continue;
            }
            let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
            let blob = append_object(&mut store, &inputs.objects, file)?;
            ensure!(
                hex::encode(&blob.sha256) == rpm.sha256,
                "bad digest for {filename}"
            );
            deps.push(Dependency {
                object_id: blob.id,
                nevra: Some(Nevra {
                    name: rpm.name.into(),
                    epoch: (rpm.epoch != "-").then(|| rpm.epoch.into()),
                    version: Some(rpm.version.into()),
                    release: Some(rpm.release.into()),
                    arch: Some(rpm.arch.into()),
                }),
                binary: Some(filename),
                origin: Some(public_origin()),
                flags: Some(DependencyFlags::default()),
                ..Default::default()
            });
            inputs.objects.push(blob);
        }
        inputs.dependencies = Some(DependencyList { entries: deps });
        if attributes {
            inputs.sources = Some(SourceList::default());
            return Ok(Self {
                work,
                attributes,
                store,
                inputs,
                recipe: ATTRIBUTE_RECIPE.into(),
                binary: format!("{ATTRIBUTE_PACKAGE}-1-1.{ARCH}.rpm"),
                source_rpm: format!("{ATTRIBUTE_PACKAGE}-1-1.src.rpm"),
            });
        }
        let source = source.context("no source RPM in lock")?;
        let source_rpm = source.filename("src");
        let binary = source.filename(ARCH);
        let source_path = work.path().join(&source_rpm);
        let source_dir = work.path().join("source");
        fs::create_dir(&source_dir)?;
        extract_srpm(&source_path, &source_dir)?;
        let mut entries = Vec::new();
        let mut source_paths = fs::read_dir(&source_dir)?.collect::<io::Result<Vec<_>>>()?;
        source_paths.sort_unstable_by_key(fs::DirEntry::file_name);
        for entry in source_paths {
            ensure!(
                entry.file_type()?.is_file(),
                "non-file extracted from signed SRPM"
            );
            let name = entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow!("{name:?}"))?;
            if name != "patch.spec" {
                let blob = append_object(&mut store, &inputs.objects, File::open(entry.path())?)?;
                entries.push(Source {
                    object_id: blob.id,
                    name,
                    ..Default::default()
                });
                inputs.objects.push(blob);
            }
        }
        inputs.sources = Some(SourceList { entries });
        let recipe = fs::read_to_string(source_dir.join("patch.spec"))?;
        ensure!(
            recipe.matches("\n%build\n").count() == 1,
            "cannot construct recipe variants"
        );
        Ok(Self {
            work,
            attributes,
            store,
            inputs,
            recipe,
            binary,
            source_rpm,
        })
    }

    pub(super) fn spec(
        &mut self,
        run_id: &str,
        profile: ExecutionProfile,
        bootstrap_filesystem: bool,
        edit_recipe: impl FnOnce(&str) -> Cow<'_, str>,
    ) -> Result<BuildSpec> {
        let mut inputs = self.inputs.clone();
        let (package, recipe_name) = if self.attributes {
            (ATTRIBUTE_PACKAGE, ATTRIBUTE_SPEC)
        } else {
            ("patch", "patch.spec")
        };
        if bootstrap_filesystem {
            // Leap's filesystem RPM exercises native payload bootstrap,
            // including merged-/usr links, and an early Lua scriptlet.
            let filesystem = inputs
                .dependencies
                .as_ref()
                .and_then(|list| {
                    list.entries.iter().find(|dep| {
                        dep.nevra
                            .as_ref()
                            .is_some_and(|nevra| nevra.name == "filesystem")
                    })
                })
                .context("Leap filesystem bootstrap package is missing")?
                .object_id;
            let install = inputs.install.as_mut().context("missing install plan")?;
            install.preinstall = Some(BootstrapList {
                object_ids: vec![filesystem],
            });
            install.runscripts = Some(BootstrapList {
                object_ids: vec![filesystem],
            });
        }
        let recipe = edit_recipe(&self.recipe);
        let local = self.attributes || matches!(recipe, Cow::Owned(_));
        // Only the recipe at the end of the object disk changes between runs.
        let blob = append_object(&mut self.store, &inputs.objects, recipe.as_bytes())?;
        self.store.set_len(blob.disk_offset + blob.size_bytes)?;
        inputs
            .sources
            .as_mut()
            .context("missing source list")?
            .entries
            .push(Source {
                object_id: blob.id,
                name: recipe_name.into(),
                origin: local.then(|| InputOrigin {
                    kind: InputOriginKind::Local.into(),
                    ..Default::default()
                }),
                ..Default::default()
            });
        inputs.objects.push(blob);
        Ok(BuildSpec {
            run_id: run_id.into(),
            identity: Some(Identity::Local(LocalIdentity {
                local_id: run_id.into(),
            })),
            target: Some(BuildTarget {
                project: "openSUSE:Leap:16.0".into(),
                repository: "standard".into(),
                package: package.into(),
                flavor: None,
            }),
            build_arch: ARCH.into(),
            target_arch: ARCH.into(),
            format: RecipeFormat::Rpm.into(),
            recipe: recipe_name.into(),
            inputs: Some(inputs),
            options: Some(BuildOptions {
                buildtime: Some(1_735_689_600),
                tools: Some(BuildToolConfig {
                    max_jobs: Some(2),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            checks: Some(CheckPolicy {
                recipe_checks: Some(true),
                post_checks: vec![CheckRule {
                    kind: CheckKind::FileValidation.into(),
                    severity: CheckSeverity::Fatal.into(),
                }],
            }),
            profile: Some(profile),
            limits: Some(BuildLimits {
                budget: Some(Budget::StaticBudget(StaticBudget {
                    memory_bytes: MEMORY,
                    disk_bytes: DISK,
                    jobs: 2,
                    cpu_limit_millis: 2_000,
                })),
                wall_timeout_ms: 240_000,
                log_idle_timeout_ms: 90_000,
                max_log_bytes: 8 * 1024 * 1024,
                max_output_bytes: 32 * 1024 * 1024,
                max_output_files: 32,
                handshake_timeout_ms: 15_000,
                heartbeat_timeout_ms: 30_000,
            }),
            required_features: Vec::new(),
        })
    }
}

fn append_object(store: &mut File, objects: &[Blob], input: impl Read) -> Result<Blob> {
    let end = objects
        .last()
        .map_or(0, |blob| blob.disk_offset + blob.size_bytes);
    store.seek(SeekFrom::Start(end))?;
    let mut sha256 = Sha256::new();
    let size_bytes = io::copy(
        &mut BufReader::new(input),
        &mut Tee {
            store,
            hash: &mut sha256,
        },
    )?;
    Ok(Blob {
        id: objects.last().map_or(1, |blob| blob.id + 1),
        disk_offset: end,
        size_bytes,
        sha256: sha256.finalize().to_vec(),
    })
}

struct Tee<'a> {
    store: &'a mut File,
    hash: &'a mut Sha256,
}

impl Write for Tee<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.store.write_all(data)?;
        self.hash.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.store.flush()
    }
}

fn public_origin() -> InputOrigin {
    InputOrigin {
        kind: InputOriginKind::PublicObs.into(),
        project: Some("openSUSE:Leap:16.0".into()),
        repository: Some("standard".into()),
        repository_arch: Some(ARCH.into()),
        ..Default::default()
    }
}

fn extract_srpm(rpm: &Path, destination: &Path) -> Result<()> {
    let mut extract = Command::new("rpm2cpio")
        .arg(rpm)
        .stdout(Stdio::piped())
        .spawn()?;
    let status = Command::new("cpio")
        .args([
            "--extract",
            "--make-directories",
            "--quiet",
            "--no-absolute-filenames",
        ])
        .stdin(extract.stdout.take().context("rpm2cpio stdout")?)
        .current_dir(destination)
        .status()?;
    ensure!(
        extract.wait()?.success() && status.success(),
        "could not extract locked SRPM"
    );
    Ok(())
}

pub(super) fn docker() -> Command {
    let mut docker = Command::new("docker");
    docker.args([
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--cgroupns=private",
        "--pids-limit=256",
        "--memory=3g",
        "--memory-swap=3g",
        "--cpus=2",
        "--security-opt=no-new-privileges",
    ]);
    docker
}

pub(super) fn mount_readonly(command: &mut Command, source: &Path, target: &str) -> Result<()> {
    let source = source.to_str().context("non-UTF-8 test path")?;
    ensure!(
        !source.contains(':'),
        "unsupported Docker bind path {source}"
    );
    command.args(["--volume", &format!("{source}:{target}:ro,Z")]);
    Ok(())
}

pub(super) fn log_tail(log: &[u8]) -> String {
    String::from_utf8_lossy(&log[log.len().saturating_sub(8192)..]).into_owned()
}

pub(super) fn has_log_line(log: &[u8], line: &str) -> bool {
    log.windows(line.len() + 2).any(|window| {
        window[0] == b'\n'
            && &window[1..=line.len()] == line.as_bytes()
            && window[line.len() + 1] == b'\n'
    })
}

pub(super) fn install_and_apply(package: &Path, source: &Path) -> Result<()> {
    let input = tempdir()?;
    fs::write(input.path().join("hello.txt"), include_bytes!("hello.txt"))?;
    fs::write(
        input.path().join("hello.patch"),
        include_bytes!("hello.patch"),
    )?;
    let mut container = docker();
    mount_readonly(&mut container, package, "/result.rpm")?;
    mount_readonly(&mut container, source, "/result.src.rpm")?;
    mount_readonly(&mut container, input.path(), "/input")?;
    let result = container
        .args([
            "--tmpfs",
            "/work:rw,nosuid,nodev,noexec,size=1048576",
            "--entrypoint",
            "/usr/bin/sh",
            IMAGE,
            "-ec",
            "test \"$(rpm -qp --qf '%{NAME}:%{SOURCEPACKAGE}' /result.src.rpm)\" = 'patch:1'
         rpm -qlp /result.src.rpm | grep -Fx patch.spec >&2
         if rpm -q patch >&2; then exit 1; fi
         rpm -i /result.rpm >&2
         rpm -V patch >&2
         test \"$(stat -c '%a:%U:%G' /usr/bin/patch)\" = '755:root:root'
         cd /work
         cp /input/hello.txt .
         /usr/bin/patch --batch -p1 < /input/hello.patch >&2
         cat hello.txt",
        ])
        .output()?;
    ensure!(
        result.status.success(),
        "offline installation or patch application failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    ensure!(
        result.stdout == b"Hello from the rebuilt Leap RPM!\n",
        "installed patch produced incorrect content: {:?}",
        String::from_utf8_lossy(&result.stdout)
    );
    Ok(())
}

pub(super) fn verify_file_attributes(main: &Path, helper: &Path) -> Result<()> {
    let tool = LockedRpm::parse(INSPECTION_LOCK.trim_end())?;
    let tool_path = fixture_cache()?.join(tool.filename(tool.arch));
    let bytes = fs::read(&tool_path).with_context(|| format!("read {}", tool_path.display()))?;
    ensure!(
        hex::encode(Sha256::digest(&bytes)) == tool.sha256,
        "incorrect getcap RPM digest"
    );
    let mut container = docker();
    mount_readonly(&mut container, main, "/main.rpm")?;
    mount_readonly(&mut container, helper, "/helper.rpm")?;
    mount_readonly(&mut container, &tool_path, "/inspection.rpm")?;
    let result = container
        .args([
            "--entrypoint",
            "/usr/bin/sh",
            IMAGE,
            "-exc",
            r#"export LC_ALL=C
               format='[%{FILENAMES}:%{FILEMODES:octal}:%{FILEUSERNAME}:%{FILEGROUPNAME}:%{FILECAPS}\n]'
               test "$(rpm -qp --qf "$format" /main.rpm)" = \
                   '/usr/share/obsr-file-attributes-note:100640:root:root:(none)'
               test "$(rpm -qp --qf "$format" /helper.rpm)" = \
                   '/usr/bin/obsr-file-attributes-helper:100751:root:root:cap_net_bind_service=ep'
               rpm -U /inspection.rpm /main.rpm /helper.rpm
               rpm -V obsr-file-attributes obsr-file-attributes-helper
               note=/usr/share/obsr-file-attributes-note
               helper=/usr/bin/obsr-file-attributes-helper
               test "$(stat -c '%a:%U:%G' "$note")" = '640:root:root'
               test "$(stat -c '%a:%U:%G' "$helper")" = '751:root:root'
               test -z "$(/usr/sbin/getcap "$note")"
               test "$(/usr/sbin/getcap "$helper")" = "$helper cap_net_bind_service=ep""#,
        ])
        .output()?;
    ensure!(
        result.status.success(),
        "offline RPM attribute verification failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}
