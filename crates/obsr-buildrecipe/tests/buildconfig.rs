use std::collections::VecDeque;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use bstr::BString;
use obsr_buildrecipe::prjconf::{
    BuildConfigContext, ConfigLayer, RepositoryFormat, SearchPath, concat_configs,
    concat_configs_for_arches, effective_format, merged_config, read_config,
};
use proptest::prelude::*;

#[test]
fn srcserver_buildconfigs_match_the_oracle() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/buildconfig");
    let mut cases = fs::read_dir(&root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    cases.sort_unstable();
    ensure!(!cases.is_empty(), "{} has no fixtures", root.display());
    for case in cases {
        compare_case(&case).with_context(|| case.display().to_string())?;
    }
    Ok(())
}

fn compare_case(case: &Path) -> Result<()> {
    let manifest = fs::read_to_string(case.join("case"))?;
    let mut lines = manifest.lines();
    let (project, repository) = split_prp(lines.next().context("missing target")?)?;
    let instance_name = lines.next().context("missing instance name")?;
    let download_url = lines.next().context("missing download URL")?;
    let vendor_project = std::iter::successors(Some(project), |name| {
        name.rsplit_once(':').map(|(parent, _)| parent)
    })
    .find(|name| {
        case.join(format!("{name}.pkg/_signkey"))
            .metadata()
            .is_ok_and(|metadata| metadata.len() > 0)
    })
    .unwrap_or(project);
    let ctx = BuildConfigContext {
        project,
        repository,
        instance_name,
        vendor_project,
        download_url: (!download_url.is_empty()).then_some(download_url),
    };
    let configs = lines
        .map(|line| {
            let (project, repository) = split_prp(line)?;
            let config = match fs::read_to_string(case.join(format!("{project}.conf"))) {
                Ok(config) => config,
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                Err(error) => return Err(error.into()),
            };
            Ok((project, repository, config))
        })
        .collect::<Result<Vec<_>>>()?;
    let path: Vec<_> = configs
        .iter()
        .map(|(project, repository, config)| ConfigLayer {
            project,
            repository,
            config,
        })
        .collect();
    let actual = concat_configs(&ctx, &path);
    let expected = fs::read(case.join("expected.conf"))?;
    assert_eq!(
        BString::from(actual.into_bytes()),
        BString::from(expected),
        "{}",
        case.display()
    );
    Ok(())
}

fn split_prp(prp: &str) -> Result<(&str, &str)> {
    prp.split_once('/').context("expected project/repository")
}

#[test]
fn config_reset_discards_ancestor_directives_and_keeps_repo_conditionals() {
    let text = merged_config(
        "Distro:Staging",
        [
            ("Distro", "base", "Type: spec\nPreinstall: obsolete\n"),
            (
                "Distro:Staging",
                "staging",
                "# reset the base\nFromScratch:\nType: spec\n\
                 %if \"%{_repository}\" == \"staging\" && %{_is_this_project}\n\
                 Preinstall: root\n%endif\n",
            ),
        ]
        .into_iter(),
    )
    .expect("at least one config layer");
    let config = read_config(b"x86_64", text.as_bytes());
    assert_eq!(config.parse_error, None);
    assert_eq!(config.preinstall, [BString::from("root")]);
}

#[test]
fn composed_config_adapts_the_debian_alias_without_touching_macro_bodies() {
    let base = "Type: arch\nRepotype: arch\nMacros:\nType: deb\n:Macros\n";
    let leaf = "%if \"%{_repository}\" == \"staging\" && %{_is_this_project}\n\
                %ifarch x86_64\n\tTyPe:\tdeb  \r\nRepotype:\n%endif\n%endif\n\
                Macros:\nType: deb\n";
    let path = [
        ConfigLayer {
            project: "Distro:Staging",
            repository: "staging",
            config: leaf,
        },
        ConfigLayer {
            project: "Distro",
            repository: "base",
            config: base,
        },
    ];
    let context = BuildConfigContext {
        project: path[0].project,
        repository: path[0].repository,
        instance_name: "",
        vendor_project: "Distro",
        download_url: None,
    };
    let merged = merged_config(
        context.project,
        path.iter()
            .rev()
            .map(|layer| (layer.project, layer.repository, layer.config)),
    )
    .expect("test supplies config layers");
    for text in [merged, concat_configs(&context, &path)] {
        assert!(text.contains("\tTyPe:\tdsc  \r\n"));
        assert_eq!(text.matches("\nType: deb\n").count(), 2);
        for (arch, expected) in [
            (b"x86_64".as_slice(), RepositoryFormat::Debian),
            (b"aarch64".as_slice(), RepositoryFormat::Arch),
        ] {
            let config = read_config(arch, text.as_bytes());
            assert_eq!(config.parse_error, None);
            assert_eq!(effective_format(&config), Ok(expected));
        }
    }
    // The byte-level OBS parser still exposes the original unsupported spelling.
    assert_eq!(read_config(b"x86_64", b"Type: deb").recipe_type, "deb");
}

#[test]
fn alpine_buildconfig_uses_the_overlay_repository_type_and_inherits_arch_settings() {
    let base = include_str!("upstream/configs/alpine.conf");
    let initial = read_config(b"x86_64", base.as_bytes());
    assert_eq!(initial.parse_error, None);
    assert_eq!(
        effective_format(&initial),
        Err("APK format requires explicit Repotype: apk".into())
    );

    let path = [
        ConfigLayer {
            project: "Alpine:Staging",
            repository: "staging",
            config: "%if \"%{_repository}\" == \"staging\" && %{_is_this_project}\n\
                     Repotype: apk\n%endif\n",
        },
        ConfigLayer {
            project: "Alpine",
            repository: "base",
            config: base,
        },
    ];
    let context = BuildConfigContext {
        project: path[0].project,
        repository: path[0].repository,
        instance_name: "",
        vendor_project: "Alpine",
        download_url: None,
    };
    let arches = [b"i686".as_slice(), b"aarch64".as_slice()];
    let merged = merged_config(
        context.project,
        path.iter()
            .rev()
            .map(|layer| (layer.project, layer.repository, layer.config)),
    )
    .expect("Alpine base and overlay layers");
    for text in [merged, concat_configs_for_arches(&context, &path, arches)] {
        for (arch, repo_arch) in arches.into_iter().zip(["x86", "aarch64"]) {
            let config = read_config(arch, text.as_bytes());
            assert_eq!(config.parse_error, None);
            assert_eq!(effective_format(&config), Ok(RepositoryFormat::Apk));
            assert_eq!(config.required, [BString::from("build-base")]);
            assert_eq!(
                config.repourl,
                [BString::from(format!(
                    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/{repo_arch}/"
                ))]
            );
        }
    }
}

#[test]
fn one_build_config_canonicalizes_a_macro_alias_on_another_architecture() {
    let path = [ConfigLayer {
        project: "Distro",
        repository: "standard",
        config: "%define recipe deb\n%ifarch x86_64\nType: dsc\n%else\n\
                 Type: %{recipe}\n%endif\nMacros:\n%recipe deb\n",
    }];
    let context = BuildConfigContext {
        project: "Distro",
        repository: "standard",
        instance_name: "",
        vendor_project: "Distro",
        download_url: None,
    };
    let arches = [b"x86_64".as_slice(), b"aarch64".as_slice()];
    let text = concat_configs_for_arches(&context, &path, arches);
    for arch in arches {
        let config = read_config(arch, text.as_bytes());
        assert_eq!(config.parse_error, None);
        assert_eq!(effective_format(&config), Ok(RepositoryFormat::Debian));
        assert!(config.rawmacros.ends_with(b"\n%recipe deb\n"));
    }
}

#[test]
fn rendering_preserves_debian_alias_spelling_in_continued_macro_definitions() {
    let text = merged_config(
        "Distro",
        [(
            "Distro",
            "base",
            "%define example first \\\nType: deb \\\nlast\nType: deb",
        )]
        .into_iter(),
    )
    .expect("test supplies a config layer");
    assert!(text.contains("%define example first \\\nType: deb \\\nlast\nType: dsc\n"));
}

fn layer_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            any::<String>(),
            Just("FromScratch:\n".to_owned()),
            Just("\t# café\n".to_owned()),
            Just("\tType:\tdeb  \r\n".to_owned()),
            Just("\x0bvisible to Perl as leading whitespace\n".to_owned()),
            Just("Macros:\n%_repository overwritten\n".to_owned()),
            Just(" \t:Macros\n\n".to_owned()),
        ],
        0..=4,
    )
    .prop_map(|parts| parts.concat())
}

const PROJECTS: &[&str] = &["Distro:Staging", "Distro", "other"];
const REPOSITORIES: &[&str] = &["standard", "base"];

fn repository_graph() -> impl Strategy<Value = (usize, Vec<Vec<usize>>)> {
    (1usize..=6).prop_flat_map(|size| {
        (
            0..size,
            prop::collection::vec(prop::collection::vec(0..size, 0..=6), size),
        )
    })
}

// BSSched/ProjPacks.pm::expandsearchpath, with graph nodes standing in for
// existing project/repository pairs and the two namespaces of %done split out.
fn oracle_search_path(root: usize, graph: &[Vec<usize>]) -> Vec<usize> {
    let mut seen = vec![false; graph.len()];
    let mut expanded = vec![false; graph.len()];
    let mut result = Vec::new();
    let mut path: VecDeque<_> = graph[root].iter().copied().collect();
    path.push_front(root);
    while let Some(target) = path.pop_front() {
        if !seen[target] {
            result.push(target);
        }
        seen[target] = true;
        if path.is_empty() {
            if expanded[target] {
                break;
            }
            expanded[target] = true;
            path.extend(graph[target].iter().copied());
        }
    }
    result
}

proptest! {
    #[test]
    fn search_path_matches_perl_oracle((root, graph) in repository_graph()) {
        let mut search = SearchPath::new(root);
        let mut remaining = graph.len();
        while let Some(tail) = search.next_tail() {
            prop_assert!(remaining > 0, "too many lookups for {graph:?} from {root}");
            remaining -= 1;
            search.expand(graph[tail].iter().copied());
        }
        prop_assert_eq!(search.into_path(), oracle_search_path(root, &graph));
    }

    #[test]
    fn concat_is_deterministic_and_skips_empty_dependency_configs(
        layers in prop::collection::vec(
            (
                prop::sample::select(PROJECTS),
                prop::sample::select(REPOSITORIES),
                layer_text(),
            ),
            0..=6,
        ),
    ) {
        let ctx = BuildConfigContext {
            project: "Distro:Staging",
            repository: "standard",
            instance_name: "",
            vendor_project: "Distro",
            download_url: None,
        };
        let mut path: Vec<_> = layers
            .iter()
            .map(|(project, repository, config)| ConfigLayer {
                project,
                repository,
                config,
            })
            .collect();
        let actual = concat_configs(&ctx, &path);
        prop_assert_eq!(&actual, &concat_configs(&ctx, &path));
        path.push(ConfigLayer {
            project: "empty",
            repository: "standard",
            config: "",
        });
        prop_assert_eq!(actual, concat_configs(&ctx, &path));
    }
}
