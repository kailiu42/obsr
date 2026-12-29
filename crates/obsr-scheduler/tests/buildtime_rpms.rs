#[expect(dead_code, reason = "the scenario tests use different fixture helpers")]
mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use common::{ARCH, Fixture, HDR, NEW_SOURCE, REPO, binary};
use obsr_model::{
    types::{MultibuildName, PackageCode, Sha256},
    xml::{
        self, BuildInfo, ProjectMeta,
        project::{ProjectChild, RepositoryChild},
    },
};
use obsr_scheduler::conflict::{CheckConflict, ConflictCause};
use obsr_solv::{BinRef, BinaryInfo};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256 as Sha256Hasher};
use wiremock::{Mock, ResponseTemplate, matchers::path};

const LEAP: &str = "openSUSE:Leap:16.0";
const SLFO: &str = "SUSE:SLFO:1.2";
const BACKPORTS: &str = "openSUSE:Backports:SLE-16.0";
const INHERITOR: &str = "Inheritor";
const SHADOW: &str = "Shadow";
const ORDINARY: &str = "ordinary";
const SERVICE_MARK: &str = "33333333333333333333333333333333";
const TAR_ROOTS: &[&str] = &["obs-service-tar", "cpio", "glibc", "tar"];
const RECOMPRESS_ROOTS: &[&str] = &[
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

const TAR: &str = r#"<services><service name="tar" mode="buildtime"/></services>"#;
const RECOMPRESS: &str = r#"<services>
    <service name="recompress" mode="buildtime">
        <param name="file">*.tar</param><param name="compression">gz</param>
    </service>
</services>"#;
const COMBO: &str = r#"<services>
    <service name="tar" mode="buildtime"/>
    <service name="recompress" mode="buildtime">
        <param name="file">*.tar</param><param name="compression">zst</param>
    </service>
</services>"#;

const COMBO_SPEC: &str = "\
Name: fixture
Version: 1.2
Release: 0
Summary: Buildtime source archive replay
License: MIT
Source0: %{name}-%{version}.tar.zst

%description
Package a payload archived by the tar and recompress services.

%prep
%setup -q

%install
install -Dpm 0755 module/payload %{buildroot}%{_datadir}/%{name}/payload

%files
%{_datadir}/%{name}/payload
";

#[derive(Clone, Copy)]
enum Membership {
    Tar,
    Recompress,
    Both,
}

impl Membership {
    fn includes(self, rpm: Self) -> bool {
        matches!(
            (self, rpm),
            (Self::Both, _)
                | (_, Self::Both)
                | (Self::Tar, Self::Tar)
                | (Self::Recompress, Self::Recompress)
        )
    }
}

struct LockedRpm {
    project: &'static str,
    bootstrap: bool,
    membership: Membership,
    sha256: Sha256,
    name: &'static str,
    epoch: &'static str,
    version: &'static str,
    release: &'static str,
    arch: &'static str,
}

fn locked_rpms() -> Result<Vec<LockedRpm>> {
    let mut pins = Vec::new();
    for (index, line) in include_str!("data/buildtime_rpms/rpms.lock")
        .lines()
        .enumerate()
    {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let [
            Some(project),
            Some(role),
            Some(membership),
            Some(sha256),
            Some(name),
            Some(epoch),
            Some(version),
            Some(release),
            Some(arch),
            Some(_path),
        ] = [(); 10].map(|()| fields.next())
        else {
            bail!("invalid RPM lock row {}", index + 1);
        };
        ensure!(
            fields.next().is_none(),
            "extra fields on RPM lock row {}",
            index + 1,
        );
        ensure!(
            matches!(role, "bootstrap" | "service" | "runtime"),
            "unknown RPM role {role}",
        );
        let membership = match membership {
            "tar" => Membership::Tar,
            "recompress" => Membership::Recompress,
            "both" => Membership::Both,
            _ => bail!("unknown RPM membership {membership}"),
        };
        pins.push(LockedRpm {
            project,
            bootstrap: role == "bootstrap",
            membership,
            sha256: sha256.parse()?,
            name,
            epoch,
            version,
            release,
            arch,
        });
    }
    Ok(pins)
}

impl LockedRpm {
    fn fixture(&self, pins: &[Self]) -> (BinaryInfo, Option<Sha256>) {
        let mut rpm = binary(self.name, self.name, HDR);
        rpm.arch = self.arch.into();
        rpm.epoch = Some(self.epoch.into());
        rpm.version = self.version.into();
        rpm.release = Some(self.release.into());
        // Simulate Requires from the service packages; the named tool roots
        // remain independent so dropping one from scheduler policy is visible.
        let service = match self.name {
            "obs-service-tar" => Some((Membership::Tar, TAR_ROOTS)),
            "obs-service-recompress" => Some((Membership::Recompress, RECOMPRESS_ROOTS)),
            _ => None,
        };
        if let Some((selected, roots)) = service {
            rpm.requires = pins
                .iter()
                .filter(|pin| {
                    !pin.bootstrap
                        && selected.includes(pin.membership)
                        && !roots.contains(&pin.name)
                })
                .map(|pin| pin.name.to_owned())
                .collect();
        }
        (rpm, Some(self.sha256.clone()))
    }
}

fn spec(name: &str) -> String {
    format!("Name: {name}\nVersion: 1\nRelease: 1\nBuildRequires: {ORDINARY}\n")
}

fn packages(cases: &[(&str, Option<&str>)]) -> Map<String, Value> {
    cases
        .iter()
        .map(|&(name, service)| {
            let mut files = json!({ (format!("{name}.spec")): spec(name) });
            if let Some(definition) = service {
                files["_service"] = json!(definition);
            }
            (name.to_owned(), json!({ "files": files }))
        })
        .collect()
}

async fn fixture(
    leap: &[(&str, Option<&str>)],
    inheritor: &[(&str, Option<&str>)],
    pins: &[LockedRpm],
    omit: Option<&str>,
) -> Result<Fixture> {
    let preinstall = pins
        .iter()
        .filter(|pin| pin.bootstrap)
        .map(|pin| pin.name)
        .collect::<Vec<_>>()
        .join(" ");
    let scenario = json!({
        "projects": {
            (LEAP): {
                "config": format!("Type: spec\nPreinstall: {preinstall}\nVMinstall: tar\n"),
                "paths": [BACKPORTS, SLFO, SHADOW],
                "packages": packages(leap),
                "binaries": { (ORDINARY): {} }
            },
            (SLFO): {},
            (BACKPORTS): {},
            (SHADOW): {},
            (INHERITOR): {
                "config": "Type: spec",
                "paths": [LEAP],
                "packages": packages(inheritor)
            }
        }
    });
    let f = Fixture::start_inline(&scenario.to_string()).await?;
    for project in [SLFO, BACKPORTS] {
        f.update_rpm_selection(project, repo_rpms(pins, project, omit))
            .await?;
    }
    Ok(f)
}

fn repo_rpms<'a>(
    pins: &'a [LockedRpm],
    project: &'a str,
    omit: Option<&'a str>,
) -> impl Iterator<Item = (BinaryInfo, Option<Sha256>)> + 'a {
    pins.iter()
        .filter(move |pin| pin.project == project && omit != Some(pin.name))
        .map(|pin| pin.fixture(pins))
}

async fn assert_assignment(
    f: &Fixture,
    project: &str,
    package: &str,
    pins: &[LockedRpm],
    selected: Option<Membership>,
) -> Result<()> {
    let assignment = f
        .claim_assignment(project, package)
        .await?
        .with_context(|| format!("claim {project}/{package}"))?;
    let info: BuildInfo = xml::from_str(&assignment.buildinfo)?;
    let actual = info
        .build_dependencies
        .iter()
        .map(|dep| Ok((dep.name.as_deref().context("missing dependency name")?, dep)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let wanted = pins.iter().filter(|pin| {
        pin.bootstrap || selected.is_some_and(|selected| selected.includes(pin.membership))
    });
    let expected: BTreeSet<_> = wanted
        .clone()
        .map(|pin| pin.name)
        .chain([ORDINARY])
        .collect();
    assert_eq!(
        actual.keys().copied().collect::<BTreeSet<_>>(),
        expected,
        "{package}",
    );
    assert_eq!(
        info.build_dependencies.len(),
        expected.len(),
        "{package}: duplicate input",
    );
    for pin in wanted {
        let dep = actual[pin.name];
        let filename = format!(
            "{}-{}-{}.{}.rpm",
            pin.name, pin.version, pin.release, pin.arch,
        );
        assert_ne!(dep.noinstall, Some(true), "{package}: {}", pin.name);
        assert_eq!(
            dep.preinstall == Some(true),
            pin.bootstrap,
            "{package}: {}",
            pin.name,
        );
        assert_eq!(
            dep.vminstall,
            (pin.name == "tar").then_some(true),
            "{package}: {}",
            pin.name,
        );
        assert_eq!(
            dep.annotation
                .as_deref()
                .and_then(|value| value.strip_prefix("obsr-buildtime-rpm-sha256:")),
            Some(pin.sha256.as_str()),
            "{package}: {}",
            pin.name,
        );
        assert_eq!(
            (
                dep.project.as_ref().map(|project| project.as_str()),
                dep.repository.as_ref().map(|repo| repo.as_str()),
                dep.repoarch.as_ref().map(|arch| arch.as_str()),
                dep.binary.as_ref().map(|filename| filename.as_str()),
                dep.arch.as_ref().map(|arch| arch.as_str()),
                dep.hdrmd5.as_ref().map(|digest| digest.as_str()),
            ),
            (
                Some(pin.project),
                Some(REPO),
                Some(ARCH),
                Some(filename.as_str()),
                Some(pin.arch),
                Some(HDR),
            ),
            "{package}: {}",
            pin.name,
        );
    }
    assert!(actual[ORDINARY].annotation.is_none());
    Ok(())
}

#[tokio::test]
async fn claimed_leap_inputs_follow_the_selected_buildtime_services() -> Result<()> {
    let pins = locked_rpms()?;
    let cases = [
        ("baseline", None),
        ("recompress-only", Some(RECOMPRESS)),
        ("combo", Some(COMBO)),
        (
            "repeated",
            Some(
                r#"<services>
                <service name="recompress" mode="buildtime">
                    <param name="file">first.tar</param><param name="compression">xz</param>
                </service>
                <service name="recompress" mode="buildtime">
                    <param name="file">second.tar</param><param name="compression">gz</param>
                </service>
            </services>"#,
            ),
        ),
        (
            "mixed",
            Some(
                r#"<services>
                <service name="tar" mode="buildtime"/>
                <service name="recompress" mode="disabled">
                    <param name="file">*.tar</param><param name="compression">gz</param>
                </service>
                <service name="set_version" mode="buildtime"/>
            </services>"#,
            ),
        ),
        (
            "unselected",
            Some(
                r#"<services>
                <service name="tar" mode="manual"/>
                <service name="recompress" mode="disabled">
                    <param name="file">*.tar</param><param name="compression">gz</param>
                </service>
                <service name="tar" mode="localonly"/>
                <service name="set_version" mode="buildtime"/>
            </services>"#,
            ),
        ),
        ("effective", Some(RECOMPRESS)),
    ];
    let mut f = fixture(&[("tar-only", Some(TAR))], &cases, &pins, None).await?;
    f.commit_service_source(
        INHERITOR,
        "effective",
        2,
        NEW_SOURCE,
        SERVICE_MARK,
        &[
            ("effective.spec", &spec("effective")),
            ("_service", TAR),
            ("_service:prepare:_service", RECOMPRESS),
        ],
    )
    .await?;
    Mock::given(path("/v1/package/Inheritor/effective/expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "xsrcmd5": SERVICE_MARK,
            "verifymd5": SERVICE_MARK,
            "hops": [],
            "service": { "project": INHERITOR, "package": "effective", "mark": SERVICE_MARK, "state": "succeeded" }
        })))
        .mount(&f.server)
        .await;

    assert_eq!(f.check(LEAP).await?.created, 1);
    assert_assignment(&f, LEAP, "tar-only", &pins, Some(Membership::Tar)).await?;
    let checked = f.check(INHERITOR).await?;
    assert_eq!(
        checked.created,
        cases.len(),
        "{:?}",
        checked.state.packstatus
    );
    for (name, selected) in [
        ("baseline", None),
        ("recompress-only", Some(Membership::Recompress)),
        ("combo", Some(Membership::Both)),
        ("repeated", Some(Membership::Recompress)),
        ("mixed", Some(Membership::Tar)),
        ("unselected", None),
        ("effective", Some(Membership::Tar)),
    ] {
        assert_assignment(&f, INHERITOR, name, &pins, selected).await?;
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the pinned RPM repository cache from data/buildtime_rpms/prepare.sh"]
async fn claims_real_leap_buildtime_rpms() -> Result<()> {
    let cache = PathBuf::from(
        env::var_os("OBSR_BUILDTIME_REPO_CACHE").context("set OBSR_BUILDTIME_REPO_CACHE")?,
    );
    let output = PathBuf::from(
        env::var_os("OBSR_BUILDTIME_ASSIGNMENT_XML")
            .context("set OBSR_BUILDTIME_ASSIGNMENT_XML")?,
    );
    let pins = locked_rpms()?;
    let repository = real_repository_pins(&pins)?;

    let (leap_name, mut leap) = staging_project(
        include_str!("../../../deploy/staging/seed/leap.xml"),
        include_str!("../../../deploy/staging/seed/prjconf"),
    )?;
    let (slfo_name, slfo) = staging_project(
        include_str!("../../../deploy/staging/seed/slfo.xml"),
        include_str!("../../../deploy/staging/seed/slfo.prjconf"),
    )?;
    let (backports_name, backports) = staging_project(
        include_str!("../../../deploy/staging/seed/backports.xml"),
        include_str!("../../../deploy/staging/seed/backports.prjconf"),
    )?;
    leap["packages"] = json!({
        "fixture": { "files": { "fixture.spec": COMBO_SPEC, "_service": COMBO } }
    });
    let scenario = json!({
        "projects": {
            (leap_name): leap,
            (slfo_name): slfo,
            (backports_name): backports,
        }
    });
    let mut f = Fixture::start_inline(&scenario.to_string()).await?;
    for (project, packages) in repository {
        let dir = cache.join("repository").join(project);
        let files = packages
            .iter()
            .map(|(name, digest)| {
                let filename = format!("{name}.rpm");
                let path = dir.join(&filename);
                ensure!(
                    rpm_sha256_matches(&path, digest)?,
                    "SHA-256 mismatch for {}",
                    path.display(),
                );
                Ok((filename, digest))
            })
            .collect::<Result<Vec<_>>>()?;
        let bins = files
            .iter()
            .map(|(filename, digest)| BinRef {
                path: Path::new(filename),
                id: digest.as_str(),
            })
            .collect::<Vec<_>>();
        f.update_rpm_selection_from_bins(project, &dir, &bins)
            .await
            .with_context(|| format!("load {project}/{REPO}/{ARCH} from {}", dir.display()))?;
    }

    let checked = f.check(LEAP).await?;
    assert_eq!(checked.created, 1, "{:?}", checked.state.packstatus);
    let assignment = f
        .claim_assignment(LEAP, "fixture")
        .await?
        .context("claim the Leap tar + recompress assignment")?;
    let info: BuildInfo = xml::from_str(&assignment.buildinfo)?;
    for pin in pins {
        let mut deps = info
            .build_dependencies
            .iter()
            .filter(|dep| dep.name.as_deref() == Some(pin.name));
        let dep = deps
            .next()
            .with_context(|| format!("missing claimed RPM {}", pin.name))?;
        assert!(deps.next().is_none(), "duplicate input {}", pin.name);
        assert_ne!(dep.noinstall, Some(true), "{}", pin.name);
        assert_eq!(dep.preinstall == Some(true), pin.bootstrap, "{}", pin.name);
        assert_eq!(
            (
                dep.project.as_ref().map(|p| p.as_str()),
                dep.repository.as_ref().map(|r| r.as_str()),
                dep.repoarch.as_ref().map(|a| a.as_str()),
                dep.epoch.as_deref().unwrap_or("0"),
                dep.version.as_deref(),
                dep.release.as_deref(),
                dep.arch.as_ref().map(|a| a.as_str()),
            ),
            (
                Some(pin.project),
                Some(REPO),
                Some(ARCH),
                pin.epoch,
                Some(pin.version),
                Some(pin.release),
                Some(pin.arch),
            ),
            "{}",
            pin.name,
        );
        let filename = format!("{}.rpm", pin.name);
        assert_eq!(
            dep.binary.as_ref().map(|file| file.as_str()),
            Some(filename.as_str()),
            "{}",
            pin.name,
        );
        assert_eq!(
            dep.annotation
                .as_deref()
                .and_then(|value| value.strip_prefix("obsr-buildtime-rpm-sha256:")),
            Some(pin.sha256.as_str()),
            "{}",
            pin.name,
        );
    }
    fs::write(&output, assignment.buildinfo)
        .with_context(|| format!("write claimed Buildtime assignment to {}", output.display()))?;
    f.close().await;
    Ok(())
}

fn staging_project(meta: &str, config: &str) -> Result<(String, Value)> {
    let project: ProjectMeta = xml::from_str(meta)?;
    let name = project.name.context("staging project name")?;
    let repo = project
        .children
        .iter()
        .find_map(|child| match child {
            ProjectChild::Repository(repo) if repo.name.as_str() == REPO => Some(repo),
            _ => None,
        })
        .with_context(|| format!("missing staging {name}/{REPO} repository"))?;
    ensure!(
        repo.children
            .iter()
            .any(|child| matches!(child, RepositoryChild::Arch(arch) if arch.as_str() == ARCH)),
        "missing staging {name}/{REPO}/{ARCH} target",
    );
    let paths = repo
        .children
        .iter()
        .filter_map(|child| match child {
            RepositoryChild::Path(path) => Some(path),
            _ => None,
        })
        .map(|path| {
            ensure!(path.repository.as_str() == REPO, "unexpected staging path");
            Ok(path.project.as_str())
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((
        name.to_string(),
        json!({ "config": config, "paths": paths, "rebuild": repo.rebuild }),
    ))
}

type RepositoryPins = BTreeMap<&'static str, BTreeMap<&'static str, Sha256>>;

fn real_repository_pins(service: &[LockedRpm]) -> Result<RepositoryPins> {
    const BASE: &str = include_str!("../../../deploy/staging/seed/base.lock");
    const OVERRIDES: &str = include_str!("data/buildtime_rpms/replay-overrides.lock");
    let read_lock = |text: &'static str| {
        text.lines().filter_map(|line| {
            let line = line.trim();
            (!line.is_empty() && !line.starts_with('#')).then(|| {
                let mut fields = line.split_ascii_whitespace();
                let [Some(project), Some(name), Some(_path), Some(digest)] =
                    [(); 4].map(|()| fields.next())
                else {
                    bail!("invalid repository RPM lock row: {line}");
                };
                ensure!(fields.next().is_none(), "extra fields in {line}");
                ensure!(matches!(project, SLFO | BACKPORTS), "unexpected {project}");
                Ok((project, name, digest.parse::<Sha256>()?))
            })
        })
    };
    let mut repository = RepositoryPins::new();
    for entry in read_lock(BASE) {
        let (project, name, sha256) = entry?;
        ensure!(
            repository
                .entry(project)
                .or_default()
                .insert(name, sha256)
                .is_none(),
            "duplicate base.lock input {project}/{name}",
        );
    }
    for entry in read_lock(OVERRIDES) {
        let (project, name, sha256) = entry?;
        let current = repository
            .get_mut(project)
            .and_then(|rpms| rpms.get_mut(name))
            .with_context(|| format!("replay override {project}/{name} is not in base.lock"))?;
        *current = sha256;
    }
    for pin in service {
        let digest = repository
            .entry(pin.project)
            .or_default()
            .entry(pin.name)
            .or_insert_with(|| pin.sha256.clone());
        ensure!(
            digest.as_str() == pin.sha256.as_str(),
            "conflicting lock for {}",
            pin.name,
        );
    }
    Ok(repository)
}

fn rpm_sha256_matches(path: &Path, expected: &Sha256) -> Result<bool> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut input = BufReader::new(
        fs::File::open(path).with_context(|| format!("open locked RPM {}", path.display()))?,
    );
    let mut hasher = Sha256Hasher::new();
    loop {
        let chunk = input
            .fill_buf()
            .with_context(|| format!("read locked RPM {}", path.display()))?;
        if chunk.is_empty() {
            break;
        }
        hasher.update(chunk);
        let len = chunk.len();
        input.consume(len);
    }
    Ok(hasher
        .finalize()
        .iter()
        .flat_map(|&byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]])
        .eq(expected.as_str().bytes()))
}

#[tokio::test]
async fn incomplete_or_replaced_buildtime_inputs_never_queue() -> Result<()> {
    const APP: &str = "app";
    const TRANSITIVE: &str = "libyaml-0-2";
    let pins = locked_rpms()?;
    let pin = pins
        .iter()
        .find(|pin| pin.name == TRANSITIVE)
        .context("missing transitive tar RPM lock row")?;
    let mut f = fixture(&[], &[(APP, Some(TAR))], &pins, Some(TRANSITIVE)).await?;

    assert_unresolvable(&mut f, APP, &format!("nothing provides {TRANSITIVE}")).await?;
    assert_no_job(&f, APP).await?;

    f.update_rpm_selection(SHADOW, [pin.fixture(&pins)]).await?;
    assert_unresolvable(
        &mut f,
        APP,
        &format!(
            "buildtime RPM {TRANSITIVE} must come from {}/standard/x86_64",
            pin.project,
        ),
    )
    .await?;
    assert_no_job(&f, APP).await?;

    f.update_rpm_selection(SHADOW, []).await?;
    f.update_rpm_selection(pin.project, repo_rpms(&pins, pin.project, None))
        .await?;
    let changed_selection = |pin: &LockedRpm| {
        let name = pin.name;
        repo_rpms(&pins, pin.project, None).map(move |(rpm, digest)| {
            let digest = if rpm.name == name { None } else { digest };
            (rpm, digest)
        })
    };
    // Swap the chosen RPM after the solver read but before it can be pinned.
    // The package name, NEVRA, repo, and simulated header digest are unchanged.
    f.race_rpm_selection(pin.project, changed_selection(pin).collect());
    let conflict = f
        .check(INHERITOR)
        .await
        .err()
        .context("scheduler accepted a replaced BuildTime RPM from a stale solver view")?;
    assert_eq!(
        conflict
            .downcast_ref::<CheckConflict>()
            .map(|err| err.cause),
        Some(ConflictCause::Producers),
        "{conflict:#}",
    );
    assert_no_job(&f, APP).await?;
    let mismatch = format!("buildtime RPM {TRANSITIVE} has a SHA-256 mismatch");
    assert_unresolvable(&mut f, APP, &mismatch).await?;
    assert_no_job(&f, APP).await?;

    f.update_rpm_selection(pin.project, repo_rpms(&pins, pin.project, None))
        .await?;
    assert_eq!(f.check(INHERITOR).await?.created, 1);

    // Preinstall inputs are pinned too. A queued job must not survive a change
    // to one of those inputs even though the BuildTime-specific RPMs are valid.
    let bootstrap = pins
        .iter()
        .find(|pin| pin.bootstrap && pin.name == "glibc")
        .context("missing glibc preinstall RPM lock row")?;
    f.update_rpm_selection(bootstrap.project, changed_selection(bootstrap))
        .await?;
    assert_unresolvable(&mut f, APP, "buildtime RPM glibc has a SHA-256 mismatch").await?;
    let state: String = sqlx::query_scalar(
        "SELECT state FROM build_jobs WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
    )
    .bind(f.target(INHERITOR).target.repository_id)
    .bind(ARCH)
    .bind(APP)
    .fetch_one(f.pool())
    .await?;
    assert_eq!(state, "cancelled");
    assert!(f.try_claim(INHERITOR, APP).await?.is_none());

    f.update_rpm_selection(bootstrap.project, repo_rpms(&pins, bootstrap.project, None))
        .await?;
    assert_eq!(f.check(INHERITOR).await?.created, 1);
    assert_assignment(&f, INHERITOR, APP, &pins, Some(Membership::Tar)).await?;
    f.close().await;
    Ok(())
}

async fn assert_unresolvable(f: &mut Fixture, package: &str, diagnostic: &str) -> Result<()> {
    let checked = f.check(INHERITOR).await?;
    assert_eq!(checked.created, 0, "{diagnostic}");
    let package_name: MultibuildName = package.parse()?;
    let status = &checked.state.packstatus.packages[&package_name];
    assert_eq!(status.code, PackageCode::Unresolvable, "{status:?}");
    assert!(
        status
            .details
            .as_deref()
            .is_some_and(|details| details.contains(diagnostic)),
        "{status:?}: expected {diagnostic}",
    );
    Ok(())
}

async fn assert_no_job(f: &Fixture, package: &str) -> Result<()> {
    assert_eq!(
        f.job_count(INHERITOR).await?,
        0,
        "{package}: persisted a job"
    );
    assert!(
        f.try_claim(INHERITOR, package).await?.is_none(),
        "{package}: claimable",
    );
    Ok(())
}
