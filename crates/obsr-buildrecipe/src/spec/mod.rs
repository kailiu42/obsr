//! In-memory RPM spec metadata and dependency parsing, following obs-build.

mod assets;
mod dependencies;
#[cfg(kani)]
mod verification;

use std::{collections::BTreeMap, sync::LazyLock};

use bstr::BString;
use regex::bytes::Regex;
use thiserror::Error;

use crate::{
    macros::MacroTable,
    perl::{is_space, split_ws, unify},
    preprocess::{
        Diagnostic, LineKind, MAX_SPEC_DIAGNOSTICS, Mode, Preprocessor, needed_for_build,
        spec_warning_prefix,
    },
    prjconf::BuildConfig,
    recipe::{RecipeContext, RecipeInfo},
};

use self::assets::Assets;

/// Maximum raw spec size accepted by the preprocessor, in bytes.
pub const MAX_INPUT_BYTES: usize = crate::preprocess::MAX_SPEC_BYTES;

// Repeating the main name in each `%package` can amplify a small spec.
const MAX_SUBPACKAGE_BYTES: usize = 16 * 1024 * 1024;

static TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?-u)^([^\x09-\x0d ]+)[\x09-\x0d ]*:[\x09-\x0d ]*([^\x09-\x0d ].*)"));
static RESTRICTED_TAG: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"(?i-u)^(Source[0-9]*|Patch[0-9]*|Url|Icon|BuildRequires|BuildPrereq|",
        r"BuildConflicts|#!BuildIgnore|#!BuildConflicts|#!BuildRequires)",
        r"[\x09-\x0d ]*:[\x09-\x0d ]*[^\x09-\x0d ]",
    ))
});
static PACKAGE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?-u)^%package[\x09-\x0d ]+(-n[\x09-\x0d ]+)?([^\x09-\x0d ]+)"));

/// Selects the obs-build dependency and metadata behavior for a parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecOptions {
    /// Keep file prerequisites even when the project does not provide them.
    pub unfiltered_prereqs: bool,
    /// Prefix build conflicts with `!` instead of treating them as ignores.
    pub conflict_deps: bool,
    /// Collect the main package description.
    pub with_description: bool,
}

impl SpecOptions {
    /// Selects the OBS backend profile, which retains conflicts and file prerequisites.
    #[must_use]
    pub const fn obs_backend() -> Self {
        Self {
            unfiltered_prereqs: true,
            conflict_deps: true,
            with_description: false,
        }
    }

    /// Selects the default obs-build profile.
    #[must_use]
    pub const fn obs_build() -> Self {
        Self {
            unfiltered_prereqs: false,
            conflict_deps: false,
            with_description: false,
        }
    }
}

/// A spec exceeded the parser's resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SpecError {
    /// The source, expansion, or resolved includes exceeded the parser's budget.
    #[error("spec parsing resource limit exceeded")]
    ResourceLimit,
}

/// Parses specs for one project configuration, reusing the initial macro table.
#[derive(Debug)]
pub struct SpecParser<'config> {
    macros: MacroTable,
    file_provides: &'config BTreeMap<BString, Vec<BString>>,
}

/// Resource use charged by the spec preprocessor, excluding the project config.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct SpecUsage {
    /// Bytes in the original spec.
    pub input_bytes: usize,
    /// Bytes read from `%include`.
    pub include_bytes: usize,
    /// Physical, continuation, and generated lines consumed.
    pub line_steps: usize,
    /// Macro expansion tokens charged.
    pub expansion_tokens: usize,
    /// Bytes of macro and expression processing charged.
    pub expansion_bytes: usize,
    /// Work charged while evaluating supported Lua string operations.
    pub lua_work: usize,
}

impl SpecUsage {
    /// Retains the high-water mark for each metric across independent parses.
    pub fn accumulate_max(&mut self, sample: Self) {
        self.input_bytes = self.input_bytes.max(sample.input_bytes);
        self.include_bytes = self.include_bytes.max(sample.include_bytes);
        self.line_steps = self.line_steps.max(sample.line_steps);
        self.expansion_tokens = self.expansion_tokens.max(sample.expansion_tokens);
        self.expansion_bytes = self.expansion_bytes.max(sample.expansion_bytes);
        self.lua_work = self.lua_work.max(sample.lua_work);
    }
}

impl<'config> SpecParser<'config> {
    /// Initializes the macro table used for each parse in this project.
    #[must_use]
    pub fn new(config: &'config BuildConfig) -> Self {
        Self {
            macros: MacroTable::from_definitions(&config.macros),
            file_provides: &config.fileprovides,
        }
    }

    /// Extracts metadata and dependencies without consulting the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`SpecError::ResourceLimit`] when preprocessing exceeds its budget.
    pub fn parse(
        &self,
        input: &[u8],
        context: &RecipeContext<'_>,
        options: SpecOptions,
    ) -> Result<RecipeInfo, SpecError> {
        self.parse_lines(
            &mut self.preprocessor(input, context),
            context.recipe_name,
            options,
            MAX_SUBPACKAGE_BYTES,
        )
    }

    /// Parses metadata and also returns resource usage, even for a rejected input.
    pub fn parse_measured(
        &self,
        input: &[u8],
        context: &RecipeContext<'_>,
        options: SpecOptions,
    ) -> (Result<RecipeInfo, SpecError>, SpecUsage) {
        let mut lines = self.preprocessor(input, context);
        let result = self.parse_lines(
            &mut lines,
            context.recipe_name,
            options,
            MAX_SUBPACKAGE_BYTES,
        );
        let (line_steps, include_bytes, expansion_tokens, expansion_bytes, lua_work) =
            lines.spec_usage();
        (
            result,
            SpecUsage {
                input_bytes: input.len(),
                include_bytes,
                line_steps,
                expansion_tokens,
                expansion_bytes,
                lua_work,
            },
        )
    }

    fn preprocessor<'src>(
        &self,
        input: &'src [u8],
        context: &RecipeContext<'src>,
    ) -> Preprocessor<'src> {
        let mut lines = Preprocessor::new(input, self.macros.clone(), Mode::Spec)
            .with_strict_spec_limits()
            .with_recipe_metadata(
                context.build_flavor.unwrap_or_default(),
                context.obs_package.unwrap_or(b"@OBS_PACKAGE@"),
            );
        if let Some(includes) = context.includes {
            lines = lines.with_include_resolver(includes);
        }
        lines
    }

    fn parse_lines(
        &self,
        lines: &mut Preprocessor<'_>,
        recipe_name: Option<&[u8]>,
        options: SpecOptions,
        subpackage_bytes: usize,
    ) -> Result<RecipeInfo, SpecError> {
        let mut spec = State {
            info: RecipeInfo::default(),
            assets: Assets::default(),
            options,
            preamble: true,
            in_description: false,
            has_if: false,
            needed: None,
            subpackage_bytes,
        };
        let mut seen_diagnostics = 0;
        loop {
            let line = lines.next();
            if lines.resource_limit_reached() {
                return Err(SpecError::ResourceLimit);
            }
            // Expansion diagnostics precede parser diagnostics on that logical line.
            let diagnostics = lines.diagnostics();
            let new = &diagnostics[seen_diagnostics..];
            if spec.info.diagnostics.len() + new.len() >= MAX_SPEC_DIAGNOSTICS {
                return Err(SpecError::ResourceLimit);
            }
            spec.info
                .diagnostics
                .extend(new.iter().map(Diagnostic::spec_bytes));
            seen_diagnostics = diagnostics.len();
            let Some(line) = line else { break };
            if let Some(needed) = needed_for_build(&line.raw) {
                spec.needed.get_or_insert_with(|| BString::from(needed));
                continue;
            }
            match line.kind {
                LineKind::EvaluatedConditional => spec.has_if = true,
                LineKind::Conditional => {}
                LineKind::Skipped => {
                    if restricted_tag(&line.raw).is_some_and(is_build_dep) {
                        spec.info.config_dependent = true;
                    }
                }
                LineKind::Active(expanded) => {
                    spec.line(
                        &expanded,
                        line.number,
                        lines.macros_mut(),
                        self.file_provides,
                    )?;
                    if spec.info.diagnostics.len() >= MAX_SPEC_DIAGNOSTICS {
                        return Err(SpecError::ResourceLimit);
                    }
                }
            }
        }
        Ok(spec.finish(recipe_name))
    }
}

struct State {
    info: RecipeInfo,
    assets: Assets,
    options: SpecOptions,
    preamble: bool,
    in_description: bool,
    has_if: bool,
    needed: Option<BString>,
    subpackage_bytes: usize,
}

impl State {
    fn line(
        &mut self,
        line: &[u8],
        number: usize,
        macros: &mut MacroTable,
        file_provides: &BTreeMap<BString, Vec<BString>>,
    ) -> Result<(), SpecError> {
        let trimmed = trim_start(line);
        if self.options.with_description && self.info.subpacks.is_empty() {
            if trimmed.starts_with(b"%description") {
                self.in_description = true;
                self.info.description = Some(BString::default());
                return Ok(());
            }
            if let Some(description) = self
                .info
                .description
                .as_mut()
                .filter(|_| self.in_description)
            {
                if !trimmed.starts_with(b"%") {
                    description.extend_from_slice(line);
                    description.push(b'\n');
                    return Ok(());
                }
                let end = trim_end(description).len();
                description.truncate(end);
                self.in_description = false;
            }
        }
        if !line.iter().any(|b| matches!(b, b'%' | b':' | b'!')) {
            return Ok(());
        }
        if self.preamble {
            if let Some(captures) = TAG.captures(line) {
                let (_, [keyword, arg]) = captures.extract();
                if self.tag(
                    &keyword.to_ascii_lowercase(),
                    trim_end(arg),
                    macros,
                    file_provides,
                ) {
                    return Ok(());
                }
            } else if let Some(directive) = line
                .strip_prefix(b"#!")
                .filter(|directive| directive.first().is_some_and(|&b| !is_space(b)))
            {
                self.flag(first_word(directive));
                return Ok(());
            } else if self.info.subpacks.is_empty() && empty_exclusive_arch(line) {
                // An empty ExclusiveArch in older specs still creates the output field.
                self.info.exclarch.get_or_insert_with(Vec::new);
            }
            if self.assets.source(line, number, &mut self.info, macros) {
                return Ok(());
            }
        } else if let Some(tag) = restricted_tag(line) {
            warn(
                &mut self.info,
                number,
                b"ignoring ",
                tag,
                b" used beyond the preamble",
            );
        }

        if let Some(package) = PACKAGE.captures(trimmed) {
            let suffix = package
                .get(2)
                .expect("package pattern captures a name")
                .as_bytes();
            let suffix = if package.get(1).is_some() {
                Subpackage::Explicit(suffix)
            } else {
                Subpackage::Relative(suffix)
            };
            let name = subpackage_name(
                self.info.name.as_ref().map(|name| name.as_slice()),
                suffix,
                &mut self.subpackage_bytes,
            )?;
            self.info.subpacks.push(name.into());
            self.preamble = true;
        } else if is_section(trimmed) {
            self.preamble = false;
        }
        Ok(())
    }

    fn tag(
        &mut self,
        keyword: &[u8],
        arg: &[u8],
        macros: &mut MacroTable,
        file_provides: &BTreeMap<BString, Vec<BString>>,
    ) -> bool {
        let subpackage = self.info.subpacks.len();
        if subpackage == 0 {
            let field = match keyword {
                b"name" => Some(&mut self.info.name),
                b"epoch" => Some(&mut self.info.epoch),
                b"version" => Some(&mut self.info.version),
                b"release" => Some(&mut self.info.release),
                b"disttag" => Some(&mut self.info.disttag),
                b"url" => Some(&mut self.info.url),
                _ => None,
            };
            if let Some(field) = field {
                let value = BString::from(first_word(arg));
                macros.set_body(keyword, value.clone());
                macros.set_body(&keyword.to_ascii_uppercase(), value.clone());
                *field = Some(value);
                return true;
            }
            match keyword {
                b"exclusivearch" => {
                    append_arches(&mut self.info.exclarch, arg);
                    return true;
                }
                b"excludearch" => {
                    append_arches(&mut self.info.badarch, arg);
                    return true;
                }
                b"summary" => {
                    self.info.summary = Some(arg.into());
                    return true;
                }
                _ => {}
            }
        }

        match keyword {
            b"version" => {
                self.info.multiversion |= self
                    .info
                    .version
                    .as_ref()
                    .is_some_and(|version| version.as_slice() != first_word(arg));
            }
            b"url" => {
                let url = BString::from(arg);
                macros.set_body(b"url", url.clone());
                self.info.urls.insert(subpackage, url);
            }
            b"icon" => self
                .info
                .icons
                .entry(subpackage)
                .or_default()
                .push(arg.into()),
            b"#!remoteasset" => self.assets.begin_remote(arg),
            b"#!remoteasseturl" => self.assets.remote_url(arg, &mut self.info),
            b"#!createarchive" => self.assets.begin_archive(arg),
            b"#!buildtarget" => {
                let target = first_word(arg);
                let target = match split_first(target, b':') {
                    Some((arch, rest)) if arch.is_empty() || arch == target_cpu(macros) => rest,
                    Some(_) => b"",
                    None => target,
                };
                self.info.build_target = truthy(target).then(|| target.into());
            }
            b"#!buildconstraint" => self.info.build_constraints.push(arg.into()),
            b"#!bcntsynctag" => self.info.bcnt_sync_tag = Some(arg.into()),
            b"requires(pre)" | b"requires(post)" | b"prereq" => {
                self.prerequisites(arg, file_provides);
            }
            b"#!onlynative" | b"#!alsonative" => {
                self.info.config_dependent |= self.has_if;
                let output = if keyword == b"#!onlynative" {
                    &mut self.info.onlynative
                } else {
                    &mut self.info.alsonative
                };
                dependencies::build(arg, macros, None, output);
            }
            keyword if is_build_dep(keyword) => {
                self.info.config_dependent |= self.has_if;
                let prefix = match keyword {
                    b"buildconflicts" | b"#!buildconflicts" if self.options.conflict_deps => {
                        Some(b'!')
                    }
                    b"buildconflicts" | b"#!buildconflicts" | b"#!buildignore" => Some(b'-'),
                    _ => None,
                };
                let start = self.info.deps.len();
                let legacy = dependencies::build(arg, macros, prefix, &mut self.info.deps);
                if keyword == b"buildrequires" && self.needed.is_some() && legacy > 2 {
                    self.info.deps.truncate(start);
                }
            }
            _ => return false,
        }
        true
    }

    fn prerequisites(&mut self, arg: &[u8], file_provides: &BTreeMap<BString, Vec<BString>>) {
        dependencies::prerequisites(arg, |dep| {
            if dep.as_ref() == b"MACRO" {
                return;
            }
            if !self.options.unfiltered_prereqs && dep.starts_with(b"/") {
                self.info.config_dependent = true;
                if !file_provides.contains_key(dep.as_ref()) {
                    return;
                }
            }
            self.info.prereqs.push(dep.into_owned().into());
        });
    }

    fn flag(&mut self, flag: &[u8]) {
        if flag.eq_ignore_ascii_case(b"forcemultiversion") {
            self.info.multiversion = true;
        } else if flag.eq_ignore_ascii_case(b"nativebuild") {
            self.info.native_build = true;
        } else if flag.eq_ignore_ascii_case(b"nouseforbuild") {
            self.info.no_use_for_build = true;
        } else if flag.eq_ignore_ascii_case(b"remoteasset") {
            self.assets.begin_remote(b"");
        } else if flag.eq_ignore_ascii_case(b"createarchive") {
            self.assets.begin_archive(b"");
        }
    }

    fn finish(mut self, recipe_name: Option<&[u8]>) -> RecipeInfo {
        if self.info.deps.is_empty()
            && let Some(needed) = self.needed.as_ref()
        {
            self.info.deps.extend(split_ws(needed).map(BString::from));
        }
        if let Some(name) = &self.info.name {
            self.info.subpacks.insert(0, name.clone());
        }
        // The fallback changes Name but not the subpackage list already assembled above.
        if self
            .info
            .name
            .as_ref()
            .is_none_or(|name| !truthy(name) || name.starts_with(b"%"))
            && let Some(name) = recipe_name.and_then(recipe_stem)
        {
            self.info.name = Some(name.into());
        }
        self.info.prereqs = unify(std::mem::take(&mut self.info.prereqs));
        self.assets.finish(&mut self.info);
        self.info
    }
}

enum Subpackage<'a> {
    Explicit(&'a [u8]),
    Relative(&'a [u8]),
}

fn subpackage_name(
    main: Option<&[u8]>,
    suffix: Subpackage<'_>,
    budget: &mut usize,
) -> Result<Vec<u8>, SpecError> {
    let (prefix, suffix) = match suffix {
        Subpackage::Explicit(name) => (None, name),
        Subpackage::Relative(suffix) => (Some(main.unwrap_or(b"unknown")), suffix),
    };
    let length = suffix.len() + prefix.map_or(0, |main| main.len() + 1);
    *budget = budget.checked_sub(length).ok_or(SpecError::ResourceLimit)?;
    let mut name = Vec::with_capacity(length);
    if let Some(main) = prefix {
        name.extend_from_slice(main);
        name.push(b'-');
    }
    name.extend_from_slice(suffix);
    Ok(name)
}

fn recipe_stem(name: &[u8]) -> Option<&[u8]> {
    let name = name.strip_suffix(b"\n").unwrap_or(name);
    name.rsplit(|b| *b == b'\n').next()?.strip_suffix(b".spec")
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static spec parser regex is valid")
}

fn restricted_tag(line: &[u8]) -> Option<&[u8]> {
    Some(RESTRICTED_TAG.captures(line)?.get(1)?.as_bytes())
}

fn is_build_dep(tag: &[u8]) -> bool {
    [
        b"buildrequires".as_slice(),
        b"buildprereq",
        b"buildconflicts",
        b"#!buildignore",
        b"#!buildconflicts",
        b"#!buildrequires",
    ]
    .iter()
    .any(|candidate| tag.eq_ignore_ascii_case(candidate))
}

fn empty_exclusive_arch(line: &[u8]) -> bool {
    const TAG: &[u8] = b"exclusivearch";
    line.get(..TAG.len())
        .is_some_and(|tag| tag.eq_ignore_ascii_case(TAG))
        && trim_start(&line[TAG.len()..]).starts_with(b":")
}

fn append_arches(list: &mut Option<Vec<BString>>, arg: &[u8]) {
    list.get_or_insert_with(Vec::new)
        .extend(split_ws(arg).map(BString::from));
}

fn is_section(line: &[u8]) -> bool {
    let Some(directive) = line.strip_prefix(b"%") else {
        return false;
    };
    let end = directive
        .iter()
        .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        .unwrap_or(directive.len());
    matches!(
        &directive[..end],
        b"prep"
            | b"generate_buildrequires"
            | b"conf"
            | b"build"
            | b"install"
            | b"check"
            | b"clean"
            | b"preun"
            | b"postun"
            | b"pretrans"
            | b"posttrans"
            | b"preuntrans"
            | b"postuntrans"
            | b"pre"
            | b"post"
            | b"files"
            | b"changelog"
            | b"description"
            | b"triggerpostun"
            | b"triggerprein"
            | b"triggerun"
            | b"triggerin"
            | b"trigger"
            | b"verifyscript"
            | b"sepolicy"
            | b"filetriggerin"
            | b"filetrigger"
            | b"filetriggerun"
            | b"filetriggerpostun"
            | b"transfiletriggerin"
            | b"transfiletrigger"
            | b"transfiletriggerun"
            | b"transfiletriggerpostun"
            | b"end"
            | b"patchlist"
            | b"sourcelist"
    )
}

fn target_cpu(macros: &MacroTable) -> &[u8] {
    macro_value(macros, b"_target_cpu", b"unknown")
}

fn macro_value<'a>(macros: &'a MacroTable, name: &[u8], default: &'a [u8]) -> &'a [u8] {
    macros
        .body(name)
        .filter(|bytes| truthy(bytes))
        .unwrap_or(default)
}

fn truthy(bytes: &[u8]) -> bool {
    !matches!(bytes, b"" | b"0")
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn trim_end(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

fn first_word(arg: &[u8]) -> &[u8] {
    split_ws(arg).next().unwrap_or_default()
}

fn split_first(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().position(|&b| b == delimiter)?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

fn warn(info: &mut RecipeInfo, line: usize, before: &[u8], tag: &[u8], after: &[u8]) {
    let mut prefix = String::new();
    spec_warning_prefix(&mut prefix, line)
        .expect("writing a spec warning prefix to String succeeds");
    let mut diagnostic = BString::from(prefix);
    diagnostic.extend_from_slice(before);
    diagnostic.extend_from_slice(tag);
    diagnostic.extend_from_slice(after);
    info.diagnostics.push(diagnostic);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prjconf::read_config;

    #[test]
    fn subpackage_budget_counts_each_prefix_and_explicit_name() {
        let config = read_config(b"x86_64", b"Type: spec");
        let parser = SpecParser::new(&config);
        let parse = |quota| {
            let mut lines = parser.preprocessor(
                b"Name: foo\n%package a\n%package -n z\n%package b\n",
                &RecipeContext::default(),
            );
            parser.parse_lines(&mut lines, None, SpecOptions::obs_backend(), quota)
        };
        assert_eq!(
            parse(11).expect("exact fit").subpacks,
            ["foo", "foo-a", "z", "foo-b"].map(BString::from)
        );
        assert_eq!(parse(10), Err(SpecError::ResourceLimit));
    }
}
