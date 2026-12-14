use std::fmt::Write as _;

use super::combine::{after_last_macro_close, from_scratch_prefix, last_open_macro_block};
use super::format::normalize_recipe_aliases;
use super::{combine_configs, read_config, truthy};

const CPU_CONSTRAINTS_FEATURE: &str = "%define _obs_feature_exclude_cpu_constraints 1\n";

/// Target repository and instance settings for rendering `_buildconfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildConfigContext<'config> {
    /// Name of the requested project.
    pub project: &'config str,
    /// Name of the requested repository.
    pub repository: &'config str,
    /// Instance name used in the vendor URI, or empty for the upstream default.
    pub instance_name: &'config str,
    /// Project used in the vendor URI, normally the project that owns the signing key.
    pub vendor_project: &'config str,
    /// Configured repository download URL, when present.
    pub download_url: Option<&'config str>,
}

/// A repository on the search path and its project configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLayer<'config> {
    /// Project whose configuration this layer contains.
    pub project: &'config str,
    /// Repository included in the layer's generated macros.
    pub repository: &'config str,
    /// Unmodified project configuration text, empty if none is configured.
    pub config: &'config str,
}

/// Renders `_buildconfig` as OBS srcserver's `concatconfigs` does.
///
/// Pass the search path nearest-first, including repositories with empty configs.
/// The OBSR Debian recipe alias is normalized in the rendered text.
#[must_use]
pub fn concat_configs(ctx: &BuildConfigContext<'_>, path: &[ConfigLayer<'_>]) -> String {
    render_configs(ctx, path, "").0
}

/// Renders a build config for the architectures of an OBSR repository.
///
/// Makes the scheduler's feature macro available when it affects the config,
/// and normalizes expanded Debian aliases when all the supplied architectures
/// select Debian. The original macro expressions and bodies are preserved.
#[must_use]
pub fn concat_configs_for_arches<'arch>(
    ctx: &BuildConfigContext<'_>,
    path: &[ConfigLayer<'_>],
    arches: impl IntoIterator<Item = &'arch [u8]>,
) -> String {
    let mut arches = arches.into_iter().peekable();
    if arches.peek().is_none() {
        return concat_configs(ctx, path);
    }
    let (mut text, macro_block) = render_configs(ctx, path, CPU_CONSTRAINTS_FEATURE);
    let mut uses_feature = false;
    let mut all_debian = true;
    let mut aliased = false;
    for arch in arches {
        let config = read_config(arch, text.as_bytes());
        aliased |= config.recipe_type == "deb";
        all_debian &= matches!(config.recipe_type.as_slice(), b"dsc" | b"deb");
        // Keep the stock srcserver output when this scheduler macro makes no
        // difference to the parsed config.
        if !uses_feature {
            uses_feature =
                config != read_config(arch, &text.as_bytes()[CPU_CONSTRAINTS_FEATURE.len()..]);
        }
        if uses_feature && !all_debian {
            break;
        }
    }
    if aliased && all_debian {
        // Only the effective Type changes; its expression can still be used by
        // subsequent directives, and obs-build must not read the override as a macro.
        let at = macro_block.unwrap_or(text.len());
        text.insert_str(at, "\nType: dsc\n");
    }
    if !uses_feature {
        drop(text.drain(..CPU_CONSTRAINTS_FEATURE.len()));
    }
    text
}

fn render_configs(
    ctx: &BuildConfigContext<'_>,
    path: &[ConfigLayer<'_>],
    preamble: &str,
) -> (String, Option<usize>) {
    let project = ctx.project;
    let mut config = format!("{preamble}%define _project {project}\n");
    let config_init_len = config.len();
    let mut macros = String::new();
    append_project_macros(&mut macros, ctx);
    let (mut old_this, mut old_in) = (None, None);
    let mut last_macro_repo = "";

    for layer in path.iter().rev() {
        let (p, r, mut contents) = (layer.project, layer.repository, layer.config);
        let is_this = p == project;
        if from_scratch_prefix(contents.as_bytes()).is_some() {
            config.truncate(config_init_len);
            // An earlier :Macros may already have flushed the initial block.
            macros.clear();
            append_project_macros(&mut macros, ctx);
            (old_this, old_in) = (None, None);
            // Srcserver retains the last macro repository across a reset.
        }
        // Distribution is derived from the path even if the target has no config.
        if is_this && r == ctx.repository {
            append_distribution(&mut macros, ctx);
        }
        if contents.is_empty() {
            continue;
        }
        writeln!(config, "\n### from {p}\n%define _repository {r}")
            .expect("formatting into a String is infallible");
        let is_in = is_this
            || project
                .strip_prefix(p)
                .is_some_and(|tail| tail.starts_with(':'));
        if old_this != Some(is_this) {
            writeln!(config, "%define _is_this_project {}", u8::from(is_this))
                .expect("formatting into a String is infallible");
        }
        if old_in != Some(is_in) {
            writeln!(config, "%define _is_in_project {}", u8::from(is_in))
                .expect("formatting into a String is infallible");
        }
        (old_this, old_in) = (Some(is_this), Some(is_in));
        writeln!(config, "#!!line {p}:0").expect("formatting into a String is infallible");

        if let Some(tail) = after_last_macro_close(contents.as_bytes()) {
            writeln!(macros, "\n### from {p}\n\n%_repository {r}")
                .expect("formatting into a String is infallible");
            write!(config, "\nMacros:\n{macros}:Macros\n\n")
                .expect("formatting into a String is infallible");
            macros.clear();
            last_macro_repo = r;
            let split = contents.len() - tail.len();
            config.push_str(&contents[..split]);
            contents = &contents[split..];
        }
        if let Some((before, body)) = split_terminated_macro_open(contents) {
            contents = before;
            write!(macros, "\n### from {p}\n%_repository {r}\n{body}")
                .expect("formatting into a String is infallible");
            last_macro_repo = r;
        }
        config.push_str(contents);
    }
    if last_macro_repo != ctx.repository {
        writeln!(
            macros,
            "\n### from {project}\n%_repository {}",
            ctx.repository
        )
        .expect("formatting into a String is infallible");
    }
    if !path
        .first()
        .is_some_and(|layer| layer.project == project && layer.repository == ctx.repository)
    {
        append_distribution(&mut macros, ctx);
    }
    if !macros.is_empty() {
        write!(config, "\nMacros:\n{macros}").expect("formatting into a String is infallible");
    }
    let macro_block = normalize_recipe_aliases(&mut config);
    (config, macro_block)
}

fn append_project_macros(macros: &mut String, ctx: &BuildConfigContext<'_>) {
    let instance = if truthy(ctx.instance_name.as_bytes()) {
        ctx.instance_name
    } else {
        "build.opensuse.org"
    };
    writeln!(macros, "%vendor obs://{instance}/{}", ctx.vendor_project)
        .expect("formatting into a String is infallible");
    if let Some(url) = ctx.download_url.filter(|url| truthy(url.as_bytes())) {
        writeln!(macros, "%_download_url {url}").expect("formatting into a String is infallible");
    }
    writeln!(macros, "%_project {}", ctx.project).expect("formatting into a String is infallible");
}

fn append_distribution(macros: &mut String, ctx: &BuildConfigContext<'_>) {
    let project = ctx.project;
    write!(macros, "\n%distribution {project}").expect("formatting into a String is infallible");
    if ctx.repository != "standard" {
        write!(macros, " / {}", ctx.repository).expect("formatting into a String is infallible");
    }
    write!(macros, "\n%_project {project}\n").expect("formatting into a String is infallible");
}

fn split_terminated_macro_open(contents: &str) -> Option<(&str, &str)> {
    // Srcserver requires an LF after `Macros:`, unlike the scheduler combiner.
    let terminated = &contents.as_bytes()[..=contents.rfind('\n')?];
    let (before, body) = last_open_macro_block(terminated)?;
    Some((
        &contents[..before.len()],
        &contents[terminated.len() - body.len()..],
    ))
}

/// Combines scheduler configs in precedence order, from furthest to nearest.
///
/// Each layer is a `(project, repository, config)` tuple. Returns `None` only
/// when the iterator yields no layers. Normalizes the OBSR Debian recipe alias.
#[must_use]
pub fn merged_config<'a>(
    target: &str,
    layers: impl Iterator<Item = (&'a str, &'a str, &'a str)>,
) -> Option<String> {
    let layers: Vec<String> = layers
        .map(|(project, repository, contents)| {
            let same = project == target;
            let ancestor = target
                .strip_prefix(project)
                .is_some_and(|tail| tail.starts_with(':'));
            // Keep a leading reset before the synthesized macros so combine_configs
            // treats it as the first non-comment in this layer.
            let (reset, contents) = split_reset(contents).unwrap_or(("", contents));
            format!(
                "{reset}\n### from {project}\n%define _repository {repository}\n\
                 %define _is_this_project {}\n%define _is_in_project {}\n\
                 #!!line {project}:{}\n{contents}",
                u8::from(same),
                u8::from(same || ancestor),
                reset.lines().count(),
            )
        })
        .collect();
    if layers.is_empty() {
        return None;
    }
    let slices: Vec<_> = layers.iter().map(|layer| layer.as_bytes()).collect();
    let combined = combine_configs(&slices);
    let mut text = format!("%define _project {target}\n{CPU_CONSTRAINTS_FEATURE}");
    write!(text, "{combined}").expect("formatting into a String is infallible");
    normalize_recipe_aliases(&mut text);
    Some(text)
}

/// Separates a scheduler config's leading `FromScratch:` line and its preamble.
#[must_use]
pub fn split_reset(contents: &str) -> Option<(&str, &str)> {
    let mut offset = 0;
    for line in contents.split_inclusive('\n') {
        if line
            .as_bytes()
            .get(..b"FromScratch:".len())
            .is_some_and(|directive| directive.eq_ignore_ascii_case(b"FromScratch:"))
        {
            return Some(contents.split_at(offset + line.len()));
        }
        if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            return None;
        }
        offset += line.len();
    }
    None
}
