use std::collections::BTreeMap;

use bstr::BString;
use obsr_buildrecipe::{
    expand::{BuildExpander, ExpandRequest, IntrepoOptions, MemRepo},
    macros::MacroTable,
    prjconf::{
        BuildConfig, BuildConfigContext, ConfigLayer, RepositoryFormat, SearchPath,
        concat_configs_for_arches, effective_format, merged_config, read_config, read_obsr_config,
    },
    recipe::RecipeContext,
    spec::{SpecOptions, SpecParser},
};

const SLFO_CONFIG: &str = include_str!("../../../deploy/staging/seed/slfo.prjconf");
const BACKPORTS_CONFIG: &str = include_str!("../../../deploy/staging/seed/backports.prjconf");
const LEAP_CONFIG: &str = include_str!("../../../deploy/staging/seed/prjconf");
const LOCK: &str = include_str!("../../../deploy/staging/seed/base.lock");
const ARCH: &[u8] = b"x86_64";
const REPOSITORY: &str = "standard";
const SLFO: &str = "SUSE:SLFO:1.2";
const BACKPORTS: &str = "openSUSE:Backports:SLE-16.0";
const LEAP: &str = "openSUSE:Leap:16.0";
const HOME: &str = "home:admin";

fn repository_path(project: &'static str, leap_parents: &[&'static str]) -> Vec<&'static str> {
    let mut path = SearchPath::new(project);
    while let Some(tail) = path.next_tail() {
        let parents: &[_] = match tail {
            HOME => &[LEAP],
            LEAP => leap_parents,
            BACKPORTS => &[SLFO],
            SLFO => &[],
            _ => unreachable!("unexpected staging project {tail}"),
        };
        path.expand(parents.iter().copied());
    }
    path.into_path()
}

fn project_config(project: &str) -> &'static str {
    match project {
        SLFO => SLFO_CONFIG,
        BACKPORTS => BACKPORTS_CONFIG,
        LEAP => LEAP_CONFIG,
        HOME => "",
        _ => unreachable!("unexpected staging project {project}"),
    }
}

fn scheduler_config(project: &str, path: &[&str]) -> BuildConfig {
    // Scheduler layers include only projects with an imported config.
    let layers = path.iter().rev().filter_map(|&layer| {
        let config = project_config(layer);
        (!config.is_empty()).then_some((layer, REPOSITORY, config))
    });
    let text = merged_config(project, layers).expect("SLFO has an imported project config");
    read_obsr_config(ARCH, text.as_bytes())
}

fn queued_config(project: &str, path: &[&str]) -> BuildConfig {
    // Srcstore takes the full nearest-first path, including empty project configs.
    let layers: Vec<_> = path
        .iter()
        .map(|&layer| ConfigLayer {
            project: layer,
            repository: REPOSITORY,
            config: project_config(layer),
        })
        .collect();
    let text = concat_configs_for_arches(
        &BuildConfigContext {
            project,
            repository: REPOSITORY,
            instance_name: "private",
            vendor_project: project,
            download_url: None,
        },
        &layers,
        [ARCH],
    );
    read_config(ARCH, text.as_bytes())
}

fn locked_owners() -> BTreeMap<&'static [u8], &'static str> {
    let mut owners = BTreeMap::new();
    for line in LOCK.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let (Some(owner), Some(package), Some(_path), Some(_sha256), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            panic!("expected project, RPM name, path, and SHA-256 in base.lock: {line}");
        };
        assert!(
            matches!(owner, SLFO | BACKPORTS),
            "unexpected owner for {package}: {owner}"
        );
        assert!(
            owners.insert(package.as_bytes(), owner).is_none(),
            "duplicate package in base.lock: {package}"
        );
    }
    owners
}

fn assert_staging_config(label: &str, config: &BuildConfig, locked: &BTreeMap<&[u8], &str>) {
    assert_eq!(config.parse_error, None, "{label}");
    assert!(config.warnings.is_empty(), "{label}: {:?}", config.warnings);
    // The non-RPM Type/Repotype blocks in the raw configs must stay inactive.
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
            locked.contains_key(package.as_slice()),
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
        (b"%{?_without_obs_scm_testsuite}", ""),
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
fn raw_staging_layers_keep_the_bootstrap_and_project_precedence() {
    let locked = locked_owners();
    for (project, expected, spec_release, backports_macro) in [
        (SLFO, &[SLFO][..], "spec:160000.<CI_CNT>.<B_CNT>", ""),
        (
            BACKPORTS,
            &[BACKPORTS, SLFO][..],
            "spec:bp160.<CI_CNT>.<B_CNT>",
            "1",
        ),
        (
            LEAP,
            &[LEAP, BACKPORTS, SLFO][..],
            "spec:lp160.<CI_CNT>.<B_CNT>",
            "0",
        ),
        (
            HOME,
            &[HOME, LEAP, BACKPORTS, SLFO][..],
            "spec:lp160.<CI_CNT>.<B_CNT>",
            "0",
        ),
    ] {
        let path = repository_path(project, &[BACKPORTS, SLFO]);
        assert_eq!(path, expected, "{project}");
        // The explicit SLFO path produces the same layers as inheriting it via Backports.
        assert_eq!(path, repository_path(project, &[BACKPORTS]), "{project}");

        let release = ["<CI_CNT>.<B_CNT>", spec_release].map(BString::from);
        for (consumer, config) in [
            ("scheduler", scheduler_config(project, &path)),
            ("srcstore", queued_config(project, &path)),
        ] {
            let label = format!("{project} ({consumer})");
            assert_staging_config(&label, &config, &locked);
            assert_eq!(
                config.release_templates.as_deref(),
                Some(release.as_slice()),
                "{label}: the nearest release directive must win"
            );
            assert_eq!(
                config
                    .support
                    .iter()
                    .any(|name| name.as_slice() == b"rpmlint-strict"),
                project == LEAP,
                "{label}: only the Leap project itself enables strict linting"
            );
            assert_eq!(
                config.preferh.contains(b"-wb-cifs-idmap-plugin".as_slice()),
                project != SLFO,
                "{label}: the Backports preference must reach Leap and Home"
            );
            let mut macros = MacroTable::from_definitions(&config.macros);
            assert_eq!(
                macros
                    .expand_line(b"%{?is_backports}")
                    .expect("expand the Backports recipe macro"),
                backports_macro,
                "{label}"
            );
            assert_eq!(
                macros
                    .expand_line(b"%{?source_date_epoch_from_changelog}")
                    .expect("expand the source date epoch macro"),
                if matches!(project, SLFO | LEAP) {
                    "Y"
                } else {
                    ""
                },
                "{label}: project conditions must not leak through inheritance"
            );
        }
    }
}

#[test]
fn raw_staging_layers_select_the_locked_shell_and_slfo_build_compiler() {
    let path = repository_path(LEAP, &[BACKPORTS, SLFO]);
    let config = scheduler_config(LEAP, &path);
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

    // Deliberately omit file capabilities. /bin/sh must come from the config,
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
    let locked = locked_owners();
    for name in ["bash-sh", "rpm-build"] {
        assert!(
            locked.contains_key(name.as_bytes()),
            "{name} is absent from base.lock"
        );
    }
    for name in [
        "cpp-build",
        "gcc-build",
        "gcc-build-PIE",
        "libstdc++-build-devel",
    ] {
        assert_eq!(locked.get(name.as_bytes()).copied(), Some(SLFO), "{name}");
    }
}
