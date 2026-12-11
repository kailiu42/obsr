//! Black-box translations of obs-build's expansion tests and wrapper edge cases.

use bstr::BString;
use obsr_buildrecipe::{
    expand::{BuildEnv, BuildExpander, ExpandRequest, IntrepoOptions, MemRepo, RepoQuery},
    prjconf::read_config,
};

fn strings(values: &[&str]) -> Vec<BString> {
    values.iter().copied().map(BString::from).collect()
}

fn repo(fixture: &str, options: IntrepoOptions) -> MemRepo {
    let mut intrepo = Vec::new();
    let mut name = "";
    for line in fixture
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (tag, deps) = line
            .split_once(": ")
            .expect("fixture repository line has a tag");
        if tag == "P" {
            name = deps
                .split_ascii_whitespace()
                .next()
                .expect("fixture provides names a package");
        }
        intrepo.extend_from_slice(format!("{tag}:{name}.noarch-0/0/0: {deps}\n").as_bytes());
    }
    MemRepo::parse(&intrepo, options)
}

fn split_values(input: &str) -> impl Iterator<Item = &str> {
    input.split(" ; ").filter(|value| !value.is_empty())
}

fn upstream(fixture: &str) {
    let mut parts = fixture.split("\n---\n");
    let repository = parts.next().expect("fixture repository section");
    let configs = parts.next().expect("fixture configuration section");
    let tests = parts.next().expect("fixture tests section");
    let configs: Vec<_> = configs
        .split('\n')
        .map(|bytes| read_config(b"noarch", bytes.replace(" ; ", "\n").as_bytes()))
        .collect();
    let repos: Vec<_> = configs
        .iter()
        .map(|config| {
            let keep_files = config
                .expandflag(b"keepfilerequires")
                .is_some_and(|flag| flag.is_truthy());
            repo(
                repository,
                IntrepoOptions {
                    no_file_deps: config.fileprovides.is_empty() && !keep_files,
                    ..IntrepoOptions::default()
                },
            )
        })
        .collect();
    let mut expanders: Vec<_> = configs
        .iter()
        .zip(&repos)
        .map(|(config, repo)| BuildExpander::new(config, repo))
        .collect();
    for (index, item) in tests.lines().enumerate() {
        let fields: Vec<_> = item.split('\t').collect();
        let config: usize = fields[0].parse().expect("fixture configuration index");
        let request = ExpandRequest::from_upstream_args(split_values(fields[2]));
        let result = expanders[config].expand(&request);
        let expected: Vec<_> = split_values(fields[3]).map(BString::from).collect();
        if fields[1] == "ok" {
            assert_eq!(
                result.expect("expected packages").packages,
                expected,
                "case {}: {item}",
                index + 1
            );
        } else {
            let mut errors = result
                .expect_err("expected dependency diagnostics")
                .diagnostics;
            // Upstream t/testlib.pm sorts the diagnostics before asserting them.
            errors.sort_unstable();
            assert_eq!(errors, expected, "case {}: {item}", index + 1);
        }
    }
}

macro_rules! upstream_vectors {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                upstream(include_str!(concat!("upstream/expand/", stringify!($name), ".txt")));
            }
        )*
    };
}

upstream_vectors!(
    conflicts,
    determinism,
    filerequires,
    obsoletes,
    ordep,
    recommends,
    recommendsforchoices,
    requires,
    richdeps,
    supplements,
);

#[test]
fn qualified_preferences_do_not_install_an_empty_package() {
    let config = read_config(b"noarch", b"Type: spec\nPrefer: foo:a foo:b\n");
    let repo = repo(
        "P: foo = 1\nR: cap\nP: a = 1 cap\nP: b = 1 cap\n",
        IntrepoOptions::default(),
    );
    let error = BuildExpander::new(&config, &repo)
        .expand(&ExpandRequest::from_args(["foo"]))
        .expect_err("only qualified preferences leave no ordered choice");
    assert_eq!(
        error.diagnostics,
        strings(&["have choice for cap needed by foo: "])
    );
}

#[test]
fn intrepo_version_files_and_testcase_notation() {
    let input = b"F:real.path.x86_64-0/0/0: binary\xff location\n\
        R:real.path.x86_64-0/0/0: lib (>> 1) (foo with bar) /file rpmlib(Foo) <= 1 lib (>> 1)\n\
        P:real.path.x86_64-0/0/0: real.path = 3:1.0-5 lib = 2\n\
        r:real.path.x86_64-0/0/0: otherproviders(lib)\n\
        s:real.path.x86_64-0/0/0: packageand(pattern:x:y)\n\
        P:old.i586-0/0/1: lib = 1\n";
    let repo = MemRepo::parse(
        input,
        IntrepoOptions {
            testcase_format: true,
            no_file_deps: true,
        },
    );
    let pkg = repo.package(b"real.path").expect("package indexed by name");
    assert_eq!(
        pkg.location.as_deref().map(Vec::as_slice),
        Some(b"binary\xff location".as_slice())
    );
    assert_eq!(
        pkg.arch.as_deref().map(Vec::as_slice),
        Some(b"x86_64".as_slice())
    );
    assert_eq!(
        pkg.epoch.as_deref().map(Vec::as_slice),
        Some(b"3".as_slice())
    );
    assert_eq!(
        pkg.version.as_deref().map(Vec::as_slice),
        Some(b"1.0".as_slice())
    );
    assert_eq!(
        pkg.release.as_deref().map(Vec::as_slice),
        Some(b"5".as_slice())
    );
    assert_eq!(pkg.requires, strings(&["lib > 1", "foo + bar"]));
    assert_eq!(pkg.recommends, strings(&["namespace:otherproviders(lib)"]));
    assert_eq!(pkg.supplements, strings(&["pattern:x & y"]));
    let config = read_config(
        b"x86_64",
        b"Binarytype: deb\nFileProvides: /binary real.path missing",
    );
    let mut query = repo.query(&config);
    assert_eq!(
        query.what_provides(b"lib:any > 1"),
        vec![b"real.path".as_slice()]
    );
    assert_eq!(
        query.what_provides(b"/binary"),
        vec![b"real.path".as_slice()]
    );
}

#[test]
fn extract_native_separates_direct_from_transitive_and_deferred_dependencies() {
    let repo = repo(
        "P: tool\nM: foreign\nP: target\nR: extra:any\nP: extra\nM: allowed\nP: late\nM: foreign",
        IntrepoOptions::default(),
    );
    let config = read_config(b"amd64", b"Binarytype: deb");
    let request = ExpandRequest::from_args([
        "--extractnative--",
        "tool",
        "target",
        "--directdepsend--",
        "late",
    ]);
    let result = BuildExpander::new(&config, &repo)
        .expand(&request)
        .expect("native packages extracted");
    assert_eq!(result.packages, strings(&["target"]));
    assert_eq!(
        result.native,
        strings(&["tool", "--directdepsend--", "late", "extra:any"])
    );
}

#[test]
fn buildenv_resolves_preinstalls_and_filters_rebuild_only_dependencies() {
    let repo = repo(
        "P: bootstrap\nR: base\nP: base\nP: vm\nR: bootstrap helper\nP: helper\n\
        P: mandatory\nR: recommended\nP: recommended\nP: local\nP: consumer\nR: mandatory\nP: root",
        IntrepoOptions::default(),
    );
    let config = read_config(
        b"x86_64",
        b"Type: spec\nExpandFlags: preinstallexpand\nPreinstall: bootstrap\n\
        VMinstall: vm\nRequired: mandatory local\nSupport: recommended\nRunscripts: bootstrap\n\
        Substitute: sysroot-packages root",
    );
    let mut env = BuildEnv::new(&config, BuildExpander::new(&config, &repo));
    assert_eq!(
        env.get_preinstalls().as_ref(),
        strings(&["base", "bootstrap"])
    );
    assert_eq!(env.get_vminstalls().as_ref(), strings(&["helper", "vm"]));
    assert_eq!(env.get_runscripts(), strings(&["bootstrap"]));
    let build = env
        .get_build(
            &strings(&["local"]),
            &ExpandRequest::from_args(["consumer"]),
        )
        .expect("build dependency expansion");
    assert_eq!(
        build.packages,
        strings(&["base", "bootstrap", "consumer", "mandatory", "recommended"])
    );
    let rebuild = env
        .get_deps(
            &strings(&["local"]),
            &ExpandRequest::from_args(["consumer"]),
        )
        .expect("rebuild dependency expansion");
    assert_eq!(rebuild.packages, strings(&["consumer", "mandatory"]));
    let sysroot = env
        .get_sysroot(&[], &ExpandRequest::default())
        .expect("sysroot substitution");
    assert_eq!(sysroot.packages, strings(&["root"]));
    assert_eq!(
        env.get_sysbuild(None, &[])
            .expect("ordinary build environment"),
        None
    );
}

#[test]
fn buildenv_distinguishes_docker_guests_from_their_setup_environment() {
    let repo = repo(
        "P: base\nP: mandatory\nP: support\nP: installer\nP: guest",
        IntrepoOptions::default(),
    );
    let config = read_config(b"x86_64", b"Type: docker\nBuildEngine: podman\n\
        Substitute: system-packages:podman installer\nPreinstall: base\nRequired: mandatory\nSupport: support");
    let mut env = BuildEnv::new(&config, BuildExpander::new(&config, &repo));
    let guest = env
        .get_build(&[], &ExpandRequest::from_args(["guest"]))
        .expect("resolve guest");
    assert_eq!(guest.packages, strings(&["guest"]));
    let setup = env
        .get_sysbuild(None, &[])
        .expect("resolve distinct setup environment");
    assert_eq!(setup, Some(strings(&["base", "installer", "mandatory"])));
}

#[test]
fn buildenv_recipe_defaults_respect_the_explicit_direct_end() {
    let config = read_config(b"noarch", b"Type: helm");
    let repo = repo("P: helm\nP: alternative helm", IntrepoOptions::default());
    let mut env = BuildEnv::new(&config, BuildExpander::new(&config, &repo));
    let request = ExpandRequest::from_args(["--directdepsend--"]);
    let error = env
        .get_build(&[], &request)
        .expect_err("helm appended beyond the direct boundary");
    assert_eq!(
        error.diagnostics,
        strings(&["have choice for helm: alternative helm"])
    );
}

#[test]
fn preinstall_failure_is_scoped_and_returns_the_legacy_list_marker() {
    let config = read_config(
        b"noarch",
        b"Preinstall: missing\nExpandFlags: preinstallexpand",
    );
    let repo = MemRepo::default();
    let mut env = BuildEnv::new(&config, BuildExpander::new(&config, &repo));
    assert_eq!(
        env.get_preinstalls().as_ref(),
        strings(&["expandpreinstalls_error"])
    );
    let error = env
        .get_build(&[], &ExpandRequest::default())
        .expect_err("missing preinstall");
    assert_eq!(
        error.diagnostics,
        strings(&["preinstalls: nothing provides missing"])
    );
}
