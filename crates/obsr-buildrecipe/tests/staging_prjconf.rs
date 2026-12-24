use std::collections::BTreeSet;

use bstr::BString;
use obsr_buildrecipe::{
    expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo},
    macros::MacroTable,
    prjconf::{
        BuildConfig, BuildConfigContext, ConfigLayer, RepositoryFormat, concat_configs_for_arches,
        effective_format, merged_config, read_config, read_obsr_config,
    },
    recipe::RecipeContext,
    spec::{SpecOptions, SpecParser},
};

const SNAPSHOT: &str = include_str!("../../../deploy/staging/seed/prjconf");
const LOCK: &str = include_str!("../../../deploy/staging/seed/base.lock");
const ARCH: &[u8] = b"x86_64";
const REPOSITORY: &str = "standard";
const LEAP: &str = "openSUSE:Leap:16.0";
const BASE: &str = "openSUSE:Leap:16.0:Base";
const HOME: &str = "home:admin";

fn scheduler_config(project: &str) -> BuildConfig {
    // Scheduler layers include only projects with an imported config.
    let text = merged_config(project, std::iter::once((BASE, REPOSITORY, SNAPSHOT)))
        .expect("Base has an imported project config");
    read_obsr_config(ARCH, text.as_bytes())
}

fn queued_config(project: &str, path: &[ConfigLayer<'_>]) -> BuildConfig {
    let text = concat_configs_for_arches(
        &BuildConfigContext {
            project,
            repository: REPOSITORY,
            instance_name: "private",
            vendor_project: project,
            download_url: None,
        },
        path,
        [ARCH],
    );
    read_config(ARCH, text.as_bytes())
}

fn locked_names() -> BTreeSet<&'static [u8]> {
    LOCK.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_ascii_whitespace().next().map(str::as_bytes))
        .collect()
}

fn assert_staging_config(label: &str, config: &BuildConfig, locked: &BTreeSet<&[u8]>) {
    assert_eq!(config.parse_error, None, "{label}");
    assert!(config.warnings.is_empty(), "{label}: {:?}", config.warnings);
    // The non-RPM Type/Repotype blocks in the snapshot must stay inactive.
    assert_eq!(
        effective_format(config),
        Ok(RepositoryFormat::Rpm),
        "{label}"
    );
    assert_eq!(
        config.repotype,
        [BString::from("rpm-md:sha512:filelists-ext")],
        "{label}"
    );
    for package in ["rpm", "bash-sh", "liblua5_4-5", "libjitterentropy3"] {
        assert!(
            config
                .preinstall
                .iter()
                .any(|name| name.as_slice() == package.as_bytes()),
            "{label} must preinstall {package}"
        );
    }
    assert!(
        config
            .vminstall
            .iter()
            .any(|name| name.as_slice() == b"kernel-obs-build"),
        "{label}"
    );
    // The scheduler looks up literal install entries by binary package name.
    for package in config.preinstall.iter().chain(&config.vminstall) {
        assert!(
            locked.contains(package.as_slice()),
            "{label}: pre/vminstall {package} is absent from base.lock"
        );
    }
    for package in ["rpm-build", "gcc-PIE"] {
        assert!(
            config
                .required
                .iter()
                .any(|name| name.as_slice() == package.as_bytes()),
            "{label} must require the {package} capability"
        );
    }
    assert!(
        config
            .support
            .iter()
            .any(|name| name.as_slice() == b"rpmlint-mini"),
        "{label}"
    );
    assert!(
        config.runscripts.is_empty(),
        "{label}: {:?}",
        config.runscripts
    );
    assert!(
        config
            .expandflag(b"keepfilerequires")
            .is_some_and(|flag| flag.is_truthy()),
        "{label}"
    );
    assert_eq!(
        config.fileprovides[b"/bin/sh".as_slice()],
        [
            "bash-legacybin",
            "bash-sh",
            "busybox-sh",
            "dash-sh",
            "zsh-sh"
        ]
        .map(BString::from),
        "{label}"
    );

    // %define is available during prjconf preprocessing, not as a recipe macro.
    assert!(
        config.preferh.contains(b"lua54-devel".as_slice()),
        "{label}"
    );
    let mut macros = MacroTable::from_definitions(&config.macros);
    for (input, expected) in [
        (b"%{?lua_pref}".as_slice(), ""),
        (b"%{?gcc_version}", "13"),
        (b"%{?source_date_epoch_from_changelog}", "Y"),
        (b"%{?_without_obs_scm_testsuite}", ""),
        (b"%{?_obs_cpu_flag_exclude}", "yes"),
    ] {
        assert_eq!(
            macros
                .expand_line(input)
                .expect("expand a staging recipe macro"),
            expected,
            "{label}: {input:?}"
        );
    }
}

#[test]
fn leap_snapshot_keeps_the_staging_bootstrap_and_macro_phases() {
    let locked = locked_names();
    assert_staging_config(
        "upstream snapshot",
        &read_config(ARCH, SNAPSHOT.as_bytes()),
        &locked,
    );

    // The queue renderer receives the nearest-first path, including empty configs.
    let home_path =
        [(HOME, ""), (LEAP, ""), (BASE, SNAPSHOT)].map(|(project, config)| ConfigLayer {
            project,
            repository: REPOSITORY,
            config,
        });
    for (project, path) in [(LEAP, &home_path[1..]), (HOME, &home_path[..])] {
        assert_staging_config(project, &scheduler_config(project), &locked);
        assert_staging_config(project, &queued_config(project, path), &locked);
    }
}

#[test]
fn leap_snapshot_selects_the_locked_shell_and_build_compiler() {
    let config = scheduler_config(LEAP);
    let spec = SpecParser::new(&config)
        .parse(
            b"Name: staging-check\n\
              BuildRequires: gcc cpp libstdc++-devel\n\
              PreReq: %{install_info_prereq}\n",
            &RecipeContext::default(),
            SpecOptions::obs_build(),
        )
        .expect("parse the staging spec");
    assert_eq!(spec.prereqs, [BString::from("/bin/sh")]);

    // Deliberately omit file capabilities. /bin/sh must come from the snapshot,
    // and the customer's same-name GCC wrappers must lose to the SLFO packages.
    let repo = MemRepo::parse(
        b"P:bash-sh.noarch-0/0/0: bash-sh\n\
          P:bash-legacybin.x86_64-0/0/0: bash-legacybin\n\
          P:dash-sh.noarch-0/0/0: dash-sh\n\
          P:gcc.x86_64-0/0/0: gcc\n\
          P:gcc-build.x86_64-0/0/0: gcc-build gcc\n\
          P:alternate-compiler.x86_64-0/0/0: alternate-compiler gcc\n\
          P:cpp.x86_64-0/0/0: cpp\n\
          P:cpp-build.x86_64-0/0/0: cpp-build cpp\n\
          P:gcc-PIE.x86_64-0/0/0: gcc-PIE\n\
          P:gcc-build-PIE.x86_64-0/0/0: gcc-build-PIE gcc-PIE\n\
          P:libstdc++-devel.x86_64-0/0/0: libstdc++-devel\n\
          P:libstdc++-build-devel.x86_64-0/0/0: libstdc++-build-devel libstdc++-devel\n\
          P:rpm-build.x86_64-0/0/0: rpm-build\n",
        IntrepoOptions::default(),
    );
    let mut request = ExpandRequest::from_args(spec.deps.iter().chain(&config.required));
    request.deferred = spec.prereqs;
    let expanded = BuildExpander::new(&config, &repo)
        .expand(&request)
        .expect("resolve the shell and compiler capabilities from the staging config");
    assert_eq!(
        expanded.packages,
        [
            "bash-sh",
            "cpp-build",
            "gcc-build",
            "gcc-build-PIE",
            "libstdc++-build-devel",
            "rpm-build",
        ]
        .map(BString::from)
    );
    let locked = locked_names();
    for name in expanded.packages {
        assert!(
            locked.contains(name.as_slice()),
            "{name} is absent from base.lock"
        );
    }
}
