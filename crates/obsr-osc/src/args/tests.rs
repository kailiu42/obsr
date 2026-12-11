use std::fs;

use tempfile::TempDir;

use super::*;

// Cases from osc/tests/test_core.py (osc@5471c710).
#[test]
fn pasted_project_and_package_arguments() {
    for arg in ["text", "/text", "text/"] {
        assert_eq!(slash_split(&[arg.into()]), ["text"]);
    }
    for arg in [
        "project/package",
        "project//package",
        "project/////////package",
    ] {
        assert_eq!(slash_split(&[arg.into()]), ["project", "package"]);
    }
}

#[test]
fn parses_optional_revision_endpoints() {
    let hash = "c4ca4238a0b923820dcc509a6f75849b";
    let other_hash = "d41d8cd98f00b204e9800998ecf8427e";
    for (value, expected) in [
        ("", (None, None)),
        (":", (None, None)),
        ("1", (Some("1"), None)),
        ("1:2", (Some("1"), Some("2"))),
        ("latest:5", (None, Some("5"))),
        (hash, (Some(hash), None)),
    ] {
        assert_eq!(
            revision(value).expect("valid revision"),
            expected,
            "{value}"
        );
    }
    assert_eq!(
        revision(&format!("{other_hash}:{hash}")).expect("two hashes"),
        (Some(other_hash), Some(hash))
    );
    for value in [":::::", "1:2:3:4:5", "bad:latest", "a:b:c"] {
        assert_eq!(
            revision(value).expect_err("invalid revision").to_string(),
            format!("Invalid revision value: {value}")
        );
    }
}

const REQUIRED: ArgOptions<'static> = ArgOptions {
    optional: false,
    default: None,
};
const OPTIONAL: ArgOptions<'static> = ArgOptions::OPTIONAL;

fn with_default(default: &str) -> ArgOptions<'_> {
    ArgOptions {
        default: Some(default),
        ..REQUIRED
    }
}

fn checkout(package: Option<&str>) -> TempDir {
    let dir = tempfile::tempdir().expect("create isolated working directory");
    let store = dir.path().join(".osc");
    fs::create_dir(&store).expect("create working-copy store");
    for (name, value) in [
        ("_osclib_version", Store::VERSION),
        ("_project", "store_project"),
        ("_apiurl", "http://localhost"),
    ] {
        fs::write(store.join(name), value).expect("write working-copy metadata");
    }
    if let Some(package) = package {
        fs::write(store.join("_package"), package).expect("write package name");
    }
    dir
}

#[derive(Debug)]
enum ParseError<'a> {
    Value(&'a str),
    NotWorkingCopy(&'a str),
}

use ParseError::{NotWorkingCopy, Value};

fn assert_parse<const N: usize>(
    input: &[&str],
    tail: &[&str],
    expected: Result<[Option<&str>; N], ParseError<'_>>,
    parse: impl for<'a> FnOnce(&mut &'a [String]) -> Result<[Option<Cow<'a, str>>; N]>,
) {
    let input: Vec<String> = input.iter().map(|value| (*value).to_owned()).collect();
    let mut remaining = input.as_slice();
    let result = parse(&mut remaining);
    match (result, expected) {
        (Ok(actual), Ok(expected)) => {
            assert_eq!(actual.each_ref().map(|value| value.as_deref()), expected);
        }
        (Err(error), Err(Value(message))) => {
            assert!(error.downcast_ref::<ValueError>().is_some(), "{error:?}");
            assert_eq!(error.to_string(), message);
        }
        (Err(error), Err(NotWorkingCopy(expected))) => {
            assert!(
                matches!(
                    error.downcast_ref::<WcError>(),
                    Some(WcError::NotWorkingCopy { expected: actual, .. }) if *actual == expected
                ),
                "{error:?}"
            );
        }
        (actual, expected) => panic!("{input:?}: expected {expected:?}, got {actual:?}"),
    }
    assert_eq!(remaining, tail, "{input:?}: remaining arguments");
}

// One test per TestPop case in osc/tests/test_commandline.py (osc@5471c710).
mod project_package {
    use super::*;

    fn check(
        cwd: &Path,
        input: &[&str],
        options: ProjectPackageOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 2], ParseError<'_>>,
    ) {
        assert_parse(input, tail, expected, |remaining| {
            let ProjectPackage { project, package } =
                pop_project_package_from_args(remaining, options, cwd)?;
            Ok([project, package])
        });
    }

    #[test]
    fn individual_args() {
        check(
            Path::new("."),
            &["project", "package", "another-arg"],
            ProjectPackageOptions::default(),
            &["another-arg"],
            Ok([Some("project"), Some("package")]),
        );
    }

    #[test]
    fn slash_separator() {
        for (arg, expected) in [
            ("project/package", ["project", "package"]),
            ("project/", ["project", ""]),
            ("/", ["", ""]),
        ] {
            check(
                Path::new("."),
                &[arg, "another-arg"],
                ProjectPackageOptions::default(),
                &["another-arg"],
                Ok(expected.map(Some)),
            );
        }
    }

    #[test]
    fn missing_project() {
        check(
            Path::new("."),
            &[],
            ProjectPackageOptions::default(),
            &[],
            Err(Value("Please specify a project")),
        );
    }

    #[test]
    fn optional_project() {
        check(
            Path::new("."),
            &[],
            ProjectPackageOptions {
                project: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([None, None]),
        );
    }

    #[test]
    fn default_project() {
        check(
            Path::new("."),
            &[],
            ProjectPackageOptions {
                project: with_default("default-project"),
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("default-project"), None]),
        );
    }

    #[test]
    fn missing_package() {
        check(
            Path::new("."),
            &["project"],
            ProjectPackageOptions::default(),
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn optional_package() {
        check(
            Path::new("."),
            &["project"],
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), None]),
        );
    }

    #[test]
    fn default_package() {
        check(
            Path::new("."),
            &["project"],
            ProjectPackageOptions {
                project: REQUIRED,
                package: ArgOptions {
                    optional: true,
                    ..with_default("default-package")
                },
                ..Default::default()
            },
            &[],
            Ok([Some("project"), None]),
        );
    }

    #[test]
    fn default_project_package() {
        check(
            Path::new("."),
            &[],
            ProjectPackageOptions {
                project: with_default("default-project"),
                package: ArgOptions {
                    optional: true,
                    ..with_default("default-package")
                },
                ..Default::default()
            },
            &[],
            Ok([Some("default-project"), Some("default-package")]),
        );
    }

    #[test]
    fn no_working_copy() {
        let cwd = tempfile::tempdir().expect("create empty directory");
        for input in [[".", "."], [".", "package"], ["project", "."]] {
            check(
                cwd.path(),
                &input,
                ProjectPackageOptions::default(),
                &[],
                Err(NotWorkingCopy("a working copy")),
            );
        }
    }

    #[test]
    fn project_and_package_from_project_working_copy() {
        let cwd = checkout(None);
        for (input, options, tail) in [
            (
                &[".", ".", "another-arg"][..],
                ProjectPackageOptions::default(),
                &["another-arg"][..],
            ),
            (&[], ProjectPackageOptions::WORKING_COPY, &[]),
        ] {
            check(
                cwd.path(),
                input,
                options,
                tail,
                Err(NotWorkingCopy("an OBS SCM working copy of a package")),
            );
        }
        for (input, mut options) in [
            (&["."][..], ProjectPackageOptions::default()),
            (&[][..], ProjectPackageOptions::WORKING_COPY),
        ] {
            options.package.optional = true;
            check(
                cwd.path(),
                input,
                options,
                &[],
                Ok([Some("store_project"), None]),
            );
        }
    }

    #[test]
    fn project_and_package_from_package_working_copy() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &[".", ".", "another-arg"],
            ProjectPackageOptions::default(),
            &["another-arg"],
            Ok([Some("store_project"), Some("store_package")]),
        );
        check(
            cwd.path(),
            &["."],
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("store_project"), None]),
        );
        for optional in [false, true] {
            let mut options = ProjectPackageOptions::WORKING_COPY;
            options.package.optional = optional;
            check(
                cwd.path(),
                &[],
                options,
                &[],
                Ok([Some("store_project"), Some("store_package")]),
            );
        }
    }

    #[test]
    fn project_requires_to_specify_package() {
        let empty = tempfile::tempdir().expect("create empty directory");
        let project = checkout(None);
        for cwd in [empty.path(), project.path()] {
            check(
                cwd,
                &["project"],
                ProjectPackageOptions::WORKING_COPY,
                &[],
                Err(Value("Please specify a package")),
            );
        }
    }
}

mod repository_arch {
    use super::*;

    fn check(
        input: &[&str],
        options: RepositoryArchOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 2], ParseError<'_>>,
    ) {
        assert_parse(input, tail, expected, |remaining| {
            let RepositoryArch { repository, arch } =
                pop_repository_arch_from_args(remaining, options)?;
            Ok([repository.map(Cow::Borrowed), arch.map(Cow::Borrowed)])
        });
    }

    #[test]
    fn individual_args() {
        check(
            &["repo", "arch", "another-arg"],
            RepositoryArchOptions::default(),
            &["another-arg"],
            Ok([Some("repo"), Some("arch")]),
        );
    }

    #[test]
    fn slash_separator() {
        for (arg, expected) in [
            ("repo/arch", ["repo", "arch"]),
            ("repo/", ["repo", ""]),
            ("/", ["", ""]),
        ] {
            check(
                &[arg, "another-arg"],
                RepositoryArchOptions::default(),
                &["another-arg"],
                Ok(expected.map(Some)),
            );
        }
    }

    #[test]
    fn missing_repository() {
        check(
            &[],
            RepositoryArchOptions::default(),
            &[],
            Err(Value("Please specify a repository")),
        );
    }

    #[test]
    fn optional_repository() {
        check(
            &[],
            RepositoryArchOptions {
                repository: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([None, None]),
        );
    }

    #[test]
    fn default_repository() {
        check(
            &[],
            RepositoryArchOptions {
                repository: with_default("repo"),
                arch: OPTIONAL,
            },
            &[],
            Ok([Some("repo"), None]),
        );
    }

    #[test]
    fn missing_arch() {
        check(
            &["repo"],
            RepositoryArchOptions::default(),
            &[],
            Err(Value("Please specify a arch")),
        );
    }

    #[test]
    fn optional_arch() {
        check(
            &["repo"],
            RepositoryArchOptions {
                arch: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("repo"), None]),
        );
    }

    #[test]
    fn default_arch() {
        check(
            &["repo"],
            RepositoryArchOptions {
                arch: with_default("arch"),
                ..Default::default()
            },
            &[],
            Err(Value("Please specify a arch")),
        );
    }
}

mod project_package_repository_arch {
    use super::*;

    fn check(
        cwd: &Path,
        input: &[&str],
        source: ProjectPackageOptions<'static>,
        build: RepositoryArchOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 4], ParseError<'_>>,
    ) {
        assert_parse(input, tail, expected, |remaining| {
            let (ProjectPackage { project, package }, RepositoryArch { repository, arch }) =
                pop_project_package_repository_arch_from_args(remaining, source, build, cwd)?;
            Ok([
                project,
                package,
                repository.map(Cow::Borrowed),
                arch.map(Cow::Borrowed),
            ])
        });
    }

    fn explicit(
        input: &[&str],
        source: ProjectPackageOptions<'static>,
        build: RepositoryArchOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 4], ParseError<'_>>,
    ) {
        check(Path::new("."), input, source, build, tail, expected);
    }

    #[test]
    fn individual_args() {
        explicit(
            &["project", "package", "repo", "arch", "another-arg"],
            Default::default(),
            Default::default(),
            &["another-arg"],
            Ok(["project", "package", "repo", "arch"].map(Some)),
        );
    }

    #[test]
    fn slash_separator() {
        explicit(
            &["project/package", "repo/arch", "another-arg"],
            Default::default(),
            Default::default(),
            &["another-arg"],
            Ok(["project", "package", "repo", "arch"].map(Some)),
        );
    }

    #[test]
    fn missing_project() {
        explicit(
            &[],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a project")),
        );
    }

    #[test]
    fn optional_project() {
        explicit(
            &[],
            ProjectPackageOptions {
                project: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([None; 4]),
        );
    }

    #[test]
    fn default_project() {
        explicit(
            &[],
            ProjectPackageOptions {
                project: with_default("project"),
                package: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([Some("project"), None, None, None]),
        );
    }

    #[test]
    fn missing_package() {
        explicit(
            &["project"],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn optional_package() {
        explicit(
            &["project"],
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([Some("project"), None, None, None]),
        );
    }

    #[test]
    fn default_package() {
        explicit(
            &["project"],
            ProjectPackageOptions {
                package: with_default("package"),
                ..Default::default()
            },
            RepositoryArchOptions {
                repository: OPTIONAL,
                ..Default::default()
            },
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn missing_repository() {
        explicit(
            &["project", "package"],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a repository")),
        );
    }

    #[test]
    fn optional_repository() {
        explicit(
            &["project", "package"],
            Default::default(),
            RepositoryArchOptions {
                repository: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), Some("package"), None, None]),
        );
    }

    #[test]
    fn default_repository() {
        explicit(
            &["project", "package"],
            Default::default(),
            RepositoryArchOptions {
                repository: with_default("repository"),
                arch: OPTIONAL,
            },
            &[],
            Ok([Some("project"), Some("package"), Some("repository"), None]),
        );
    }

    #[test]
    fn missing_arch() {
        explicit(
            &["project", "package", "repo"],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a arch")),
        );
    }

    #[test]
    fn optional_arch() {
        explicit(
            &["project", "package", "repository"],
            Default::default(),
            RepositoryArchOptions {
                arch: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), Some("package"), Some("repository"), None]),
        );
    }

    #[test]
    fn default_arch() {
        explicit(
            &["project", "package", "repository"],
            Default::default(),
            RepositoryArchOptions {
                arch: with_default("arch"),
                ..Default::default()
            },
            &[],
            Err(Value("Please specify a arch")),
        );
    }

    #[test]
    fn no_working_copy() {
        let cwd = tempfile::tempdir().expect("create empty directory");
        check(
            cwd.path(),
            &["repo", "arch"],
            ProjectPackageOptions::WORKING_COPY,
            Default::default(),
            &["repo", "arch"],
            Err(NotWorkingCopy("a working copy")),
        );
    }

    #[test]
    fn working_copy() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["repo", "arch"],
            ProjectPackageOptions::WORKING_COPY,
            Default::default(),
            &[],
            Ok(["store_project", "store_package", "repo", "arch"].map(Some)),
        );
    }

    #[test]
    fn working_copy_extra_arg() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["repo", "arch", "another-arg"],
            ProjectPackageOptions::WORKING_COPY,
            Default::default(),
            &[],
            Err(Value("Please specify a arch")),
        );
    }

    #[test]
    fn working_copy_optional_arch() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["repository"],
            ProjectPackageOptions::WORKING_COPY,
            RepositoryArchOptions {
                arch: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([
                Some("store_project"),
                Some("store_package"),
                Some("repository"),
                None,
            ]),
        );
    }
}

mod project_package_target_project_target_package {
    use super::*;

    fn check(
        cwd: &Path,
        input: &[&str],
        source: ProjectPackageOptions<'static>,
        target: ProjectPackageOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 4], ParseError<'_>>,
    ) {
        assert_parse(input, tail, expected, |remaining| {
            let (
                ProjectPackage { project, package },
                ProjectPackage {
                    project: target_project,
                    package: target_package,
                },
            ) = pop_project_package_targetproject_targetpackage_from_args(
                remaining, source, target, cwd,
            )?;
            Ok([project, package, target_project, target_package])
        });
    }

    fn explicit(
        input: &[&str],
        source: ProjectPackageOptions<'static>,
        target: ProjectPackageOptions<'static>,
        tail: &[&str],
        expected: Result<[Option<&str>; 4], ParseError<'_>>,
    ) {
        check(Path::new("."), input, source, target, tail, expected);
    }

    #[test]
    fn individual_args() {
        explicit(
            &[
                "project",
                "package",
                "target-project",
                "target-package",
                "another-arg",
            ],
            Default::default(),
            Default::default(),
            &["another-arg"],
            Ok(["project", "package", "target-project", "target-package"].map(Some)),
        );
    }

    #[test]
    fn slash_separator() {
        explicit(
            &[
                "project/package",
                "target-project/target-package",
                "another-arg",
            ],
            Default::default(),
            Default::default(),
            &["another-arg"],
            Ok(["project", "package", "target-project", "target-package"].map(Some)),
        );
    }

    #[test]
    fn missing_project() {
        explicit(
            &[],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a project")),
        );
    }

    #[test]
    fn optional_project() {
        explicit(
            &[],
            ProjectPackageOptions {
                project: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([None; 4]),
        );
    }

    #[test]
    fn default_project() {
        explicit(
            &[],
            ProjectPackageOptions {
                project: with_default("project"),
                package: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([Some("project"), None, None, None]),
        );
    }

    #[test]
    fn missing_package() {
        explicit(
            &["project"],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn optional_package() {
        explicit(
            &["project"],
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            Default::default(),
            &[],
            Ok([Some("project"), None, None, None]),
        );
    }

    #[test]
    fn default_package() {
        explicit(
            &["project"],
            ProjectPackageOptions {
                package: with_default("package"),
                ..Default::default()
            },
            ProjectPackageOptions {
                project: OPTIONAL,
                ..Default::default()
            },
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn missing_target_project() {
        explicit(
            &["project", "package"],
            Default::default(),
            ProjectPackageOptions {
                project: OPTIONAL,
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), Some("package"), None, None]),
        );
    }

    #[test]
    fn optional_target_project() {
        explicit(
            &["project", "package"],
            Default::default(),
            ProjectPackageOptions {
                project: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), Some("package"), None, None]),
        );
    }

    #[test]
    fn default_target_project() {
        explicit(
            &["project", "package"],
            Default::default(),
            ProjectPackageOptions {
                project: with_default("package"),
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([Some("project"), Some("package"), Some("package"), None]),
        );
    }

    #[test]
    fn missing_target_package() {
        explicit(
            &["project", "package", "target-project"],
            Default::default(),
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([
                Some("project"),
                Some("package"),
                Some("target-project"),
                None,
            ]),
        );
    }

    #[test]
    fn optional_target_package() {
        explicit(
            &["project", "package", "target-project"],
            Default::default(),
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([
                Some("project"),
                Some("package"),
                Some("target-project"),
                None,
            ]),
        );
    }

    #[test]
    fn default_target_package() {
        explicit(
            &["project", "package", "target-project"],
            Default::default(),
            ProjectPackageOptions {
                package: with_default("target-package"),
                ..Default::default()
            },
            &[],
            Err(Value("Please specify a package")),
        );
    }

    #[test]
    fn no_working_copy() {
        let cwd = tempfile::tempdir().expect("create empty directory");
        check(
            cwd.path(),
            &["target-project", "target-package"],
            ProjectPackageOptions::WORKING_COPY,
            Default::default(),
            &["target-project", "target-package"],
            Err(NotWorkingCopy("a working copy")),
        );
    }

    #[test]
    fn working_copy() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["target-project", "target-package"],
            ProjectPackageOptions::WORKING_COPY,
            Default::default(),
            &[],
            Ok([
                "store_project",
                "store_package",
                "target-project",
                "target-package",
            ]
            .map(Some)),
        );
    }

    #[test]
    fn working_copy_missing_target_package() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["target-project"],
            ProjectPackageOptions::WORKING_COPY,
            ProjectPackageOptions {
                package: OPTIONAL,
                ..Default::default()
            },
            &[],
            Ok([
                Some("store_project"),
                Some("store_package"),
                Some("target-project"),
                None,
            ]),
        );
    }

    #[test]
    fn working_copy_extra_arg() {
        let cwd = checkout(Some("store_package"));
        check(
            cwd.path(),
            &["target-project", "target-package", "another-arg"],
            Default::default(),
            Default::default(),
            &[],
            Err(Value("Please specify a package")),
        );
    }
}
