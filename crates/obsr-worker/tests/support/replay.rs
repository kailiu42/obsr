use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use obsr_proto::worker::v1::{AssignJob, BinaryInput, ResultFile};
use sha2::{Digest as _, Sha256};

use super::storage::{LockedBinary, ReplayInputs};
use super::{
    BuildRunner, Published, Worker, assignment, hex_md5, hex_sha256, lower_hex, source_revision,
};

const DSC: &str = "obsr-replay-dsc_1.0.dsc";
const DSC_TAR: &str = "obsr-replay-dsc_1.0.tar.xz";
const DSC_RECIPE: &[u8] = include_bytes!("../fixtures/multiformat/obsr-replay-dsc_1.0.dsc");
const DSC_ARCHIVE: &[u8] = include_bytes!("../fixtures/multiformat/obsr-replay-dsc_1.0.tar.xz");
const CONTROL_RECIPE: &[u8] = include_bytes!("../fixtures/multiformat/debian.control");
const ARCH_MESSAGE: &[u8] = include_bytes!("../fixtures/multiformat/arch-message.txt");
const DSC_SOURCES: &[(&str, &[u8])] = &[(DSC, DSC_RECIPE), (DSC_TAR, DSC_ARCHIVE)];
const CONTROL_SOURCES: &[(&str, &[u8])] = &[
    ("debian.control", CONTROL_RECIPE),
    (
        "source.obscpio",
        include_bytes!("../fixtures/multiformat/source.obscpio"),
    ),
];
const ARCH_SOURCES: &[(&str, &[u8])] = &[
    (
        "PKGBUILD",
        include_bytes!("../fixtures/multiformat/PKGBUILD"),
    ),
    ("arch-message.txt", ARCH_MESSAGE),
];
const APK_RECIPE: &str = "_service:replay:APKBUILD";
const APK_SOURCES: &[(&str, &[u8])] = &[
    (
        APK_RECIPE,
        include_bytes!("../fixtures/multiformat/APKBUILD"),
    ),
    (
        "apk-message.txt",
        include_bytes!("../fixtures/multiformat/apk-message.txt"),
    ),
];
const APK_CONFIG: &str = include_str!("../fixtures/multiformat/alpine.conf");
const APK_MAIN: &str = "obsr-replay-apk-1.0-r1.apk";
const APK_EXTRA: &str = "obsr-replay-apk-extra-1.0-r1.apk";
const BUILDINFO: &str = include_str!("../fixtures/multiformat/buildinfo.xml");
// obs-build a1d70618b41ab5bc2f31985ae20d9af106060745
const BUILD_SHA256: &str = "e07a4cf8a421a50a64d964c26d130c36fd9ee8ac772b064c3fffd57531009fc2";
const OBS_BUILD: &str = "/usr/bin/build";
const GETBINARYID: &str = "/usr/lib/build/getbinaryid";
const REPO_ARCH: &str = "x86_64";
pub(crate) const DEADLINE: Duration = Duration::from_secs(21 * 60);

#[derive(Clone, Copy)]
pub(crate) enum Scenario {
    Dsc,
    Control,
    Arch,
    Apk,
}

impl Scenario {
    pub(crate) async fn launch(self, job: u64, lease: u64) -> (Worker, AssignJob) {
        let package_dir = replay_package_directory();
        let (sources, recipe, package, lock, mut config) = match self {
            Self::Dsc => (
                DSC_SOURCES,
                DSC,
                "obsr-replay-dsc",
                "debian-packages.lock",
                read_fixture("debian.conf"),
            ),
            Self::Control => (
                CONTROL_SOURCES,
                "debian.control",
                "obsr-replay-control",
                "debian-packages.lock",
                read_fixture("debian.conf"),
            ),
            Self::Arch => (
                ARCH_SOURCES,
                "PKGBUILD",
                "obsr-replay",
                "arch-packages.lock",
                read_fixture("arch.conf"),
            ),
            Self::Apk => (
                APK_SOURCES,
                APK_RECIPE,
                "obsr-replay-apk",
                "alpine-packages.lock",
                APK_CONFIG.into(),
            ),
        };
        if matches!(self, Self::Dsc) {
            // Leave source production to obs-build's hard links in this replay.
            config.push_str("\nSubstitute: dsc:build_cmd dpkg-buildpackage -b -us -uc\n");
        }
        let project = match self {
            Self::Dsc | Self::Control => "Replay:Debian12",
            Self::Arch => "Replay:Arch",
            Self::Apk => "Replay:Alpine322",
        };
        let (binaries, dependencies) = locked_binaries(&package_dir, &read_fixture(lock), project);
        let buildinfo = replay_buildinfo(package, recipe, sources, &config, &dependencies);
        let assignment = assignment(job, lease, 22 * 60, buildinfo);
        let inputs = ReplayInputs { sources, binaries };
        (
            Worker::launch(1, 25 * 60, "chroot", BuildRunner::ObsBuild, Some(inputs)).await,
            assignment,
        )
    }

    pub(crate) fn expected_results(self) -> &'static [&'static str] {
        match self {
            Self::Dsc => &[
                "_buildenv",
                "_statistics",
                "logfile",
                "meta",
                DSC,
                DSC_TAR,
                "obsr-replay-dsc_1.0_all.deb",
                "obsr-replay-dsc_1.0_amd64.buildinfo",
                "obsr-replay-dsc_1.0_amd64.changes",
            ],
            Self::Control => &[
                "_buildenv",
                "_statistics",
                "logfile",
                "meta",
                "obsr-replay-control_1.0.dsc",
                "obsr-replay-control_1.0.tar.xz",
                "obsr-replay-control_1.0_all.deb",
                "obsr-replay-control_1.0_amd64.buildinfo",
                "obsr-replay-control_1.0_amd64.changes",
            ],
            Self::Arch => &[
                "_buildenv",
                "_statistics",
                "logfile",
                "makepkg.conf",
                "meta",
                "obsr-replay-extra-1.0-1-any.pkg.tar.zst",
                "obsr-replay-main-1.0-1-any.pkg.tar.zst",
            ],
            Self::Apk => &[
                "_buildenv",
                "_statistics",
                "logfile",
                "meta",
                APK_MAIN,
                APK_EXTRA,
            ],
        }
    }

    pub(crate) fn check_packages(self, worker: &Worker, commit: &Published) {
        let output = tempfile::tempdir().expect("create package inspection directory");
        let stored = |name: &str| verified_upload(worker, commit, name).0;
        let materialize = |name: &str| {
            let path = output.path().join(name);
            fs::write(&path, stored(name)).expect("save uploaded artifact for inspection");
            path
        };
        match self {
            Self::Dsc => {
                let path = materialize("obsr-replay-dsc_1.0_all.deb");
                check_deb(
                    &path,
                    "obsr-replay-dsc",
                    b"Built from the OBSR DSC fixture.\n",
                );
                for &(name, original) in DSC_SOURCES {
                    assert_eq!(
                        stored(name),
                        original,
                        "rewritten Debian source input {name}"
                    );
                }
            }
            Self::Control => {
                let path = materialize("obsr-replay-control_1.0_all.deb");
                let message = b"Built from the OBSR unpacked control fixture.\n";
                check_deb(&path, "obsr-replay-control", message);
                let source = materialize("obsr-replay-control_1.0.tar.xz");
                // dpkg-source archives the build directory, which obs-build
                // need not name after the source package. Check both files
                // under the same top-level directory without unpacking it.
                let listing = text(checked(Command::new("tar").arg("-tf").arg(&source)));
                let root = listing
                    .lines()
                    .find_map(|entry| entry.strip_suffix("/debian/control"))
                    .filter(|root| !root.is_empty() && !root.contains('/') && *root != "..")
                    .unwrap_or_else(|| panic!("missing source control in {listing}"));
                assert_eq!(
                    tar_member(&source, &format!("{root}/debian/control")),
                    CONTROL_RECIPE
                );
                assert_eq!(tar_member(&source, &format!("{root}/message.txt")), message);
            }
            Self::Arch => {
                let main = materialize("obsr-replay-main-1.0-1-any.pkg.tar.zst");
                check_arch(&main, "obsr-replay-main", "message.txt");
                let extra = materialize("obsr-replay-extra-1.0-1-any.pkg.tar.zst");
                check_arch(&extra, "obsr-replay-extra", "extra.txt");
                let extra_info = text(tar_member(&extra, ".PKGINFO"));
                assert!(
                    extra_info
                        .lines()
                        .any(|line| line == "depend = obsr-replay-main=1.0-1")
                );
            }
            Self::Apk => {
                check_apk(
                    &materialize(APK_MAIN),
                    "obsr-replay-apk",
                    "OBSR Alpine replay primary package",
                    "message.txt",
                    b"Alpine replay primary payload.\n",
                    None,
                );
                check_apk(
                    &materialize(APK_EXTRA),
                    "obsr-replay-apk-extra",
                    "OBSR Alpine replay split package",
                    "extra.txt",
                    b"Alpine replay split payload.\n",
                    Some("obsr-replay-apk=1.0-r1"),
                );
            }
        }
    }
}

pub(crate) async fn apk_cancel_fixture() -> Worker {
    let inputs = ReplayInputs {
        sources: APK_SOURCES,
        binaries: Vec::new(),
    };
    Worker::launch(1, 120, "chroot", BuildRunner::Fixture, Some(inputs)).await
}

pub(crate) fn apk_cancel_assignment(job: u64, lease: u64) -> AssignJob {
    assignment(
        job,
        lease,
        90,
        replay_buildinfo("obsr-replay-apk", APK_RECIPE, APK_SOURCES, APK_CONFIG, ""),
    )
}

fn replay_buildinfo(
    package: &str,
    recipe: &str,
    sources: &[(&str, &[u8])],
    config: &str,
    dependencies: &str,
) -> String {
    BUILDINFO
        .replace("@PACKAGE@", package)
        .replace("@REVISION@", &source_revision(sources))
        .replace("@RECIPE@", recipe)
        .replace("@CONFIG@", config)
        .replace("@DEPENDENCIES@", dependencies)
}

pub(crate) fn uploaded_xml<'a>(
    worker: &Worker,
    commit: &'a Published,
    name: &str,
) -> (String, &'a ResultFile) {
    let (bytes, file) = verified_upload(worker, commit, name);
    (
        String::from_utf8(bytes).expect("uploaded metadata is UTF-8"),
        file,
    )
}

pub(crate) fn verified_upload<'a>(
    worker: &Worker,
    commit: &'a Published,
    name: &str,
) -> (Vec<u8>, &'a ResultFile) {
    let file = commit
        .request
        .files
        .iter()
        .find(|file| file.name == name)
        .unwrap_or_else(|| panic!("missing manifest entry for {name}"));
    let bytes = worker.storage.staged(commit.request.job_id, name);
    assert_eq!(file.size, bytes.len() as u64, "{name} length");
    assert_eq!(file.sha256, hex_sha256(&bytes), "{name} SHA-256");
    assert_eq!(file.md5, hex_md5(&bytes), "{name} MD5");
    (bytes, file)
}

fn replay_package_directory() -> PathBuf {
    assert!(
        cfg!(target_arch = "x86_64") && rustix::process::geteuid().as_raw() == 0,
        "run real obs-build replays as root in a disposable x86_64 container"
    );
    let directory = std::env::var_os("OBSR_REAL_BUILD_PACKAGES")
        .expect("set OBSR_REAL_BUILD_PACKAGES to the directory of pinned SHA-256 package blobs");
    assert_eq!(
        lower_hex(&sha256_file(Path::new(OBS_BUILD))),
        BUILD_SHA256,
        "install the pinned obs-build at {OBS_BUILD}"
    );
    fs::canonicalize(directory).expect("open the replay package blob directory")
}

fn read_fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/multiformat")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn locked_binaries(directory: &Path, lock: &str, project: &str) -> (Vec<LockedBinary>, String) {
    // getbinaryid uses the real format suffix to select the package header parser.
    let named = tempfile::tempdir().expect("create directory for named package blobs");
    let mut query = Command::new(GETBINARYID);
    query.env_remove("BUILD_DIR");
    let mut binaries = Vec::new();
    let mut dep_flags = Vec::new();
    for row in lock
        .lines()
        .map(str::trim)
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
    {
        let columns: Vec<_> = row.split_whitespace().collect();
        let &[digest, size, filename, name, flags, _location] = columns.as_slice() else {
            panic!("invalid package lock row: {row}");
        };
        assert_eq!(digest.len(), 64, "invalid SHA-256 in package lock: {row}");
        assert!(
            digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid SHA-256: {row}"
        );
        assert!(
            filename
                .bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || b"._-+%:~".contains(&byte) })
                && !filename.starts_with('.'),
            "invalid package filename: {row}"
        );
        assert!(
            name.bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || b"._-+".contains(&byte) }),
            "invalid package name: {row}"
        );
        let size = size.parse().expect("package length in the lock");
        let path = directory.join(digest);
        let metadata = fs::metadata(&path)
            .unwrap_or_else(|error| panic!("missing locked {filename} ({digest}): {error}"));
        assert_eq!(
            metadata.len(),
            size,
            "package lock size mismatch: {filename}"
        );
        let sha256 = sha256_file(&path);
        assert_eq!(
            lower_hex(&sha256),
            digest,
            "package lock digest mismatch: {filename}"
        );
        let alias = named.path().join(filename);
        symlink(&path, &alias).expect("give locked package its archive suffix");
        query.arg(alias);
        binaries.push(LockedBinary {
            record: BinaryInput {
                project: project.into(),
                repository: "locked".into(),
                arch: REPO_ARCH.into(),
                package: name.into(),
                name: name.into(),
                filename: filename.into(),
                hdrmd5: String::new(),
                sha256: digest.into(),
                size,
                url: String::new(),
            },
            path,
            sha256,
        });
        dep_flags.push(flags);
    }
    assert!(!binaries.is_empty(), "empty {project} package lock");
    let checksums = text(checked(&mut query));
    assert_eq!(
        checksums.lines().count(),
        binaries.len(),
        "header digest count"
    );
    let mut dependencies = String::new();
    for ((binary, flags), header) in binaries.iter_mut().zip(dep_flags).zip(checksums.lines()) {
        assert!(
            header.len() == 32 && header.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid package header digest: {header}"
        );
        let record = &mut binary.record;
        record.hdrmd5 = header.into();
        write!(
            &mut dependencies,
            r#"  <bdep name="{}" project="{project}" repository="locked" repoarch="{REPO_ARCH}" package="{}" binary="{}" hdrmd5="{header}""#,
            record.name, record.package, record.filename
        )
        .expect("write dependency");
        if let Some(stem) = record.filename.strip_suffix(".apk") {
            let (version, release) = stem
                .strip_prefix(record.name.as_str())
                .and_then(|version_release| version_release.strip_prefix('-'))
                .and_then(|version_release| version_release.rsplit_once('-'))
                .filter(|(version, release)| !version.is_empty() && release.starts_with('r'))
                .unwrap_or_else(|| panic!("missing version and release in {}", record.filename));
            write!(
                &mut dependencies,
                r#" version="{version}" release="{release}""#
            )
            .expect("write APK dependency version");
        }
        if flags != "-" {
            for flag in flags.split(',') {
                assert!(
                    matches!(
                        flag,
                        "preinstall"
                            | "vminstall"
                            | "runscripts"
                            | "noinstall"
                            | "installonly"
                            | "notmeta"
                    ),
                    "unknown lock flag {flag}"
                );
                write!(&mut dependencies, " {flag}=\"1\"").expect("write dependency flag");
            }
        }
        dependencies.push_str("/>\n");
    }
    (binaries, dependencies)
}

fn sha256_file(path: &Path) -> [u8; 32] {
    let file = File::open(path).unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    let mut reader = BufReader::new(file);
    let mut digest = Sha256::new();
    loop {
        let chunk = reader.fill_buf().expect("read checksum input");
        if chunk.is_empty() {
            break;
        }
        digest.update(chunk);
        let count = chunk.len();
        reader.consume(count);
    }
    digest.finalize().into()
}

fn check_deb(path: &Path, package: &str, message: &[u8]) {
    let control = text(checked(Command::new("dpkg-deb").arg("--field").arg(path)));
    for (field, expected) in [
        ("Package", package),
        ("Version", "1.0"),
        ("Architecture", "all"),
    ] {
        assert_eq!(
            control.lines().find_map(|line| line
                .split_once(": ")
                .filter(|(name, _)| *name == field)
                .map(|(_, value)| value)),
            Some(expected),
            "{field} in {}",
            path.display()
        );
    }
    let data = path.with_extension("tar");
    fs::write(
        &data,
        checked(Command::new("dpkg-deb").arg("--fsys-tarfile").arg(path)),
    )
    .expect("save Debian package file table");
    assert_eq!(
        tar_member(&data, &format!("./usr/share/{package}/message.txt")),
        message
    );
}

fn check_arch(path: &Path, package: &str, filename: &str) {
    let pkginfo = text(tar_member(path, ".PKGINFO"));
    for (field, expected) in [("pkgname", package), ("pkgver", "1.0-1"), ("arch", "any")] {
        assert_eq!(
            pkginfo.lines().find_map(|line| line
                .split_once(" = ")
                .filter(|(name, _)| *name == field)
                .map(|(_, value)| value)),
            Some(expected),
            "{field} in {}",
            path.display()
        );
    }
    assert_eq!(
        tar_member(path, &format!("usr/share/{package}/{filename}")),
        ARCH_MESSAGE
    );
}

fn check_apk(
    path: &Path,
    package: &str,
    description: &str,
    filename: &str,
    payload: &[u8],
    dependency: Option<&str>,
) {
    let pkginfo = text(apk_member(path, ".PKGINFO"));
    for (key, expected) in [
        ("pkgname", package),
        ("pkgver", "1.0-r1"),
        ("arch", "noarch"),
        ("pkgdesc", description),
        ("origin", "obsr-replay-apk"),
        ("license", "MIT"),
    ] {
        assert_eq!(
            apk_field(&pkginfo, key).next(),
            Some(expected),
            "{key} in {}",
            path.display()
        );
    }
    assert!(
        apk_field(&pkginfo, "depend").eq(dependency),
        "unexpected dependencies in {}:\n{pkginfo}",
        path.display()
    );
    assert_eq!(
        apk_member(path, &format!("usr/share/obsr-replay-apk/{filename}")),
        payload,
        "payload in {}",
        path.display()
    );
}

fn apk_field<'a>(pkginfo: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    pkginfo.lines().filter_map(move |line| {
        let (field, value) = line.split_once(" = ")?;
        (field == key).then_some(value)
    })
}

fn apk_member(path: &Path, member: &str) -> Vec<u8> {
    // An APK v2 concatenates gzip members for its signature, control and data.
    checked(
        Command::new("tar")
            .args([
                "--extract",
                "--gzip",
                "--ignore-zeros",
                "--to-stdout",
                "--file",
            ])
            .arg(path)
            .args(["--", member]),
    )
}

fn tar_member(archive: &Path, member: &str) -> Vec<u8> {
    checked(
        Command::new("tar")
            .args(["--extract", "--to-stdout", "--file"])
            .arg(archive)
            .args(["--", member]),
    )
}

fn checked(command: &mut Command) -> Vec<u8> {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("package metadata must be UTF-8")
}
