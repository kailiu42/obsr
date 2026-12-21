use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use bstr::BString;

use super::{BuildConfig, FlagValue, default_substitute, define_macro, trim_space_start, truthy};
use crate::macros::{MacroTable, add_raw_macros};
use crate::perl::{lc_ascii, split_ws, unify};
use crate::preprocess::{Diagnostic, LineKind, Mode, Preprocessor};

// Standard architecture definitions used by obs-build 20261204 (Build.pm).
const STANDARD_MACROS: &[u8] = b"
%define nil
%define ix86    i386 i486 i586 i686 pentium3 pentium4 athlon geode
%define x86_64  x86_64 x86_64_v2 x86_64_v3 x86_64_v4 amd64 em64t
%define arm32   armv3l armv4b armv4l armv4tl armv5tl armv5tel armv5tejl armv6l armv6hl armv7l armv7hl armv7hnl armv8l armv8hl armv8hnl armv8hcnl
%define arm     %{arm32}
%define arml    armv3l armv4l armv5l armv5tel armv6l armv6hl armv7l armv7hl armv7hnl
%define armb    armv4b armv5b armv5teb
%define arm64   aarch64
%define mips32  mips mipsel mipsr6 mipsr6el
%define mips64  mips64 mips64el mips64r6 mips64r6el
%define mipseb  mips mipsr6 mips64 mips64r6
%define mipsel  mipsel mipsr6el mips64el mips64r6el
%define mips    %{mips32} %{mips64}
%define loongarch64 loongarch64
%define sparc   sparc sparcv8 sparcv9 sparcv9v sparc64 sparc64v
%define alpha   alpha alphaev56 alphaev6 alphaev67
%define power64 ppc64 ppc64p7 ppc64le
%define riscv32 riscv32
%define riscv64 riscv64
%define riscv128 riscv128
%define riscv   %{riscv32} %{riscv64} %{riscv128}";

/// Parses an in-memory project config, retaining compatibility diagnostics.
///
/// Only the standard architecture macros are available initially. `DistMacro:`,
/// `Target:` and `Macros:` contribute to the returned recipe macros, not to
/// preprocessing the config itself.
#[must_use]
pub fn read_config(arch: &[u8], config: &[u8]) -> BuildConfig {
    parse_config(arch, config, |_| {})
}

/// Parses an OBSR project config, adapting the expanded Debian recipe alias.
///
/// Unlike [`read_config`], this accepts `Type: deb` even when obtained from a
/// macro. It derives the binary type and defaults from the canonical `dsc` type.
#[must_use]
pub fn read_obsr_config(arch: &[u8], config: &[u8]) -> BuildConfig {
    parse_config(arch, config, |config| {
        if config.recipe_type == "deb" {
            config.recipe_type = "dsc".into();
        }
    })
}

fn parse_config(arch: &[u8], config: &[u8], adapt: impl FnOnce(&mut BuildConfig)) -> BuildConfig {
    let mut result = initial_config(arch);
    if !config.is_empty() {
        read_directives(&mut result, config);
    }
    adapt(&mut result);
    finalize(&mut result);
    result
}

fn read_directives(result: &mut BuildConfig, config: &[u8]) {
    let macros = MacroTable::from_definitions(&result.macros);
    let mut lines = Preprocessor::new(config, macros, Mode::Config);
    let mut seen_directive = false;
    for line in lines.by_ref() {
        match line.kind {
            LineKind::Active(bytes) | LineKind::Unexpanded(bytes) => {
                read_directive(result, bytes.as_ref(), &mut seen_directive);
            }
            LineKind::Skipped | LineKind::Conditional | LineKind::EvaluatedConditional => {}
        }
    }
    if result.parse_error.is_none() {
        result.parse_error = lines.diagnostics().first().map(config_diagnostic);
    }
}

fn config_diagnostic(diagnostic: &Diagnostic) -> BString {
    // Preserve the original bytes in file names and error payloads.
    let file = diagnostic
        .file
        .as_deref()
        .map(|file| file.as_slice())
        .filter(|file| truthy(file));
    let mut message = Vec::new();
    if diagnostic.line != 0 {
        message.extend_from_slice(b"line ");
        if let Some(file) = file {
            message.extend_from_slice(file);
            message.push(b':');
        }
        message.extend_from_slice(diagnostic.line.to_string().as_bytes());
    } else if let Some(file) = file {
        message.extend_from_slice(file);
    }
    if !message.is_empty() {
        message.extend_from_slice(b": ");
    }
    if let Some((prefix, payload)) = diagnostic.error.byte_payload() {
        message.extend_from_slice(prefix.as_bytes());
        message.extend_from_slice(payload);
    } else {
        message.extend_from_slice(diagnostic.error.to_string().as_bytes());
    }
    message.into()
}

fn initial_config(arch: &[u8]) -> BuildConfig {
    let mut macros: Vec<_> = STANDARD_MACROS
        .split(|&b| b == b'\n')
        .map(BString::from)
        .collect();
    macros.push(define_macro(b"_target_cpu ", arch));
    macros.push(define_macro(b"_target_os ", b"linux"));
    BuildConfig {
        arch: arch.into(),
        preinstall: Vec::new(),
        vminstall: Vec::new(),
        required: Vec::new(),
        support: Vec::new(),
        keep: Vec::new(),
        prefer: Vec::new(),
        ignore: Vec::new(),
        conflict: Vec::new(),
        runscripts: Vec::new(),
        ignorerebuild: Vec::new(),
        alsonative: Vec::new(),
        onlynative: Vec::new(),
        repotype: Vec::new(),
        patterntype: Vec::new(),
        constraint: Vec::new(),
        expandflags: Vec::new(),
        buildflags: Vec::new(),
        publishflags: Vec::new(),
        repourl: Vec::new(),
        registryurl: Vec::new(),
        assetsurl: Vec::new(),
        publishfilter: Vec::new(),
        substitute: BTreeMap::new(),
        substitute_vers: BTreeMap::new(),
        fileprovides: BTreeMap::new(),
        exportfilter: BTreeMap::new(),
        optflags: BTreeMap::new(),
        order: BTreeMap::new(),
        preferh: BTreeSet::new(),
        ignoreh: BTreeSet::new(),
        conflicth: BTreeMap::new(),
        recipe_type: BString::default(),
        binarytype: BString::default(),
        buildengine: None,
        release: Some("<CI_CNT>.<B_CNT>".into()),
        release_templates: None,
        cicntstart: None,
        releaseprg: None,
        releasesuffix: None,
        target: None,
        hostarch: None,
        singleexport: Some(BString::default()),
        rawmacros: BString::default(),
        macros,
        modules: None,
        parse_error: None,
        warnings: Vec::new(),
        expandflag_values: BTreeMap::new(),
        buildflag_values: BTreeMap::new(),
        publishflag_values: BTreeMap::new(),
    }
}

fn read_directive(config: &mut BuildConfig, line: &[u8], seen_directive: &mut bool) {
    let mut args = split_ws(line);
    let Some(keyword) = args.next() else { return };
    let lower;
    let keyword = if keyword.iter().any(u8::is_ascii_uppercase) {
        lower = lc_ascii(keyword);
        lower.as_slice()
    } else {
        keyword
    };
    if let Some(field) = ListField::parse(keyword) {
        update_list(field.get_mut(config), args);
        *seen_directive = true;
        return;
    }

    match keyword {
        b"macros:" => {
            let body = line
                .iter()
                .position(|&b| b == b'\n')
                .map_or(line, |offset| &line[offset + 1..]);
            if let Some(body) = body.strip_prefix(b"!\n") {
                config.rawmacros.clear();
                config.rawmacros.extend_from_slice(body);
            } else {
                config.rawmacros.extend_from_slice(body);
            }
        }
        b"distmacro:" => {
            // Awk's `split(' ', $line, 2)` keeps all trailing bytes of the second field.
            let definition = trim_space_start(&trim_space_start(line)[keyword.len()..]);
            if !definition.is_empty() {
                config.macros.push(define_macro(b"", definition));
            }
        }
        b"substitute:" => {
            let Some(key) = args.next() else { return };
            update_map(&mut config.substitute, key, args);
        }
        b"fileprovides:" => {
            let Some(key) = args.next() else { return };
            update_map(&mut config.fileprovides, key, args);
        }
        b"exportfilter:" => {
            let Some(key) = args.next() else { return };
            config
                .exportfilter
                .insert(key.into(), args.map(BString::from).collect());
        }
        b"optflags:" => {
            let Some(key) = args.next() else { return };
            config.optflags.insert(key.into(), join_words(args));
        }
        b"order:" => {
            for key in args {
                if key == b"!*" {
                    config.order.clear();
                } else if let Some(key) = key.strip_prefix(b"!") {
                    config.order.remove(key);
                } else if !config.order.contains_key(key) {
                    config.order.insert(key.into(), 1);
                }
            }
        }
        b"publishfilter:" => config.publishfilter = args.map(BString::from).collect(),
        b"repotype:" => config.repotype = unify(args).into_iter().map(BString::from).collect(),
        b"patterntype:" => {
            config.patterntype = unify(args).into_iter().map(BString::from).collect()
        }
        b"type:" => config.recipe_type = args.next().map_or_else(BString::default, BString::from),
        b"binarytype:" => {
            config.binarytype = args.next().map_or_else(BString::default, BString::from);
        }
        b"buildengine:" => config.buildengine = args.next().map(BString::from),
        b"release:" => {
            let templates: Vec<_> = args.map(BString::from).collect();
            config.release = templates.first().cloned();
            config.release_templates = Some(templates);
        }
        b"cicntstart:" => config.cicntstart = args.next().map(BString::from),
        b"releaseprg:" => config.releaseprg = args.next().map(BString::from),
        b"releasesuffix:" => config.releasesuffix = Some(join_words(args)),
        b"changetarget:" | b"target:" => {
            let target = join_words(args);
            if truthy(target.as_ref()) {
                let cpu = target.split(|&b| b == b'-').next().unwrap_or_default();
                config.macros.push(define_macro(b"_target_cpu ", cpu));
            }
            config.target = Some(target);
        }
        b"hostarch:" => config.hostarch = Some(join_words(args)),
        b"constraint:" => {
            let value = join_words(args);
            if value.as_slice() == b"!*" {
                config.constraint.clear();
            } else {
                config.constraint.push(value);
            }
        }
        b"singleexport:" => config.singleexport = args.next().map(BString::from),
        b"fromscratch:" => {
            if *seen_directive {
                config.parse_error = Some("FromScratch directive must come first".into());
            }
            return;
        }
        [b'#' | b'%', ..] => return,
        other => {
            let mut warning = b"unknown keyword in config: ".to_vec();
            warning.extend_from_slice(other);
            config.warnings.push(warning.into());
        }
    }
    *seen_directive = true;
}

/// A config directive that edits one list field with [`update_list`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListField {
    Preinstall,
    Vminstall,
    Required,
    Support,
    Keep,
    Prefer,
    Ignore,
    Conflict,
    Runscripts,
    Ignorerebuild,
    Alsonative,
    Onlynative,
    Expandflags,
    Buildflags,
    Publishflags,
    Repourl,
    Registryurl,
    Assetsurl,
}

impl ListField {
    #[cfg(any(test, kani))]
    pub(super) const ALL: [Self; 18] = [
        Self::Preinstall,
        Self::Vminstall,
        Self::Required,
        Self::Support,
        Self::Keep,
        Self::Prefer,
        Self::Ignore,
        Self::Conflict,
        Self::Runscripts,
        Self::Ignorerebuild,
        Self::Alsonative,
        Self::Onlynative,
        Self::Expandflags,
        Self::Buildflags,
        Self::Publishflags,
        Self::Repourl,
        Self::Registryurl,
        Self::Assetsurl,
    ];

    /// Looks up a lowercased directive keyword, including its colon.
    pub(super) fn parse(keyword: &[u8]) -> Option<Self> {
        Some(match keyword {
            b"preinstall:" => Self::Preinstall,
            b"vminstall:" => Self::Vminstall,
            b"required:" => Self::Required,
            b"support:" => Self::Support,
            b"keep:" => Self::Keep,
            b"prefer:" => Self::Prefer,
            b"ignore:" => Self::Ignore,
            b"conflict:" => Self::Conflict,
            b"runscripts:" => Self::Runscripts,
            b"ignorerebuild:" => Self::Ignorerebuild,
            b"alsonative:" => Self::Alsonative,
            b"onlynative:" => Self::Onlynative,
            b"expandflags:" => Self::Expandflags,
            b"buildflags:" => Self::Buildflags,
            b"publishflags:" => Self::Publishflags,
            b"repourl:" => Self::Repourl,
            b"registryurl:" => Self::Registryurl,
            b"assetsurl:" => Self::Assetsurl,
            _ => return None,
        })
    }

    /// The lowercased keyword, including its colon.
    #[cfg(any(test, kani))]
    pub(super) fn keyword(self) -> &'static [u8] {
        match self {
            Self::Preinstall => b"preinstall:",
            Self::Vminstall => b"vminstall:",
            Self::Required => b"required:",
            Self::Support => b"support:",
            Self::Keep => b"keep:",
            Self::Prefer => b"prefer:",
            Self::Ignore => b"ignore:",
            Self::Conflict => b"conflict:",
            Self::Runscripts => b"runscripts:",
            Self::Ignorerebuild => b"ignorerebuild:",
            Self::Alsonative => b"alsonative:",
            Self::Onlynative => b"onlynative:",
            Self::Expandflags => b"expandflags:",
            Self::Buildflags => b"buildflags:",
            Self::Publishflags => b"publishflags:",
            Self::Repourl => b"repourl:",
            Self::Registryurl => b"registryurl:",
            Self::Assetsurl => b"assetsurl:",
        }
    }

    pub(super) fn get_mut(self, config: &mut BuildConfig) -> &mut Vec<BString> {
        match self {
            Self::Preinstall => &mut config.preinstall,
            Self::Vminstall => &mut config.vminstall,
            Self::Required => &mut config.required,
            Self::Support => &mut config.support,
            Self::Keep => &mut config.keep,
            Self::Prefer => &mut config.prefer,
            Self::Ignore => &mut config.ignore,
            Self::Conflict => &mut config.conflict,
            Self::Runscripts => &mut config.runscripts,
            Self::Ignorerebuild => &mut config.ignorerebuild,
            Self::Alsonative => &mut config.alsonative,
            Self::Onlynative => &mut config.onlynative,
            Self::Expandflags => &mut config.expandflags,
            Self::Buildflags => &mut config.buildflags,
            Self::Publishflags => &mut config.publishflags,
            Self::Repourl => &mut config.repourl,
            Self::Registryurl => &mut config.registryurl,
            Self::Assetsurl => &mut config.assetsurl,
        }
    }
}

fn join_words<'bytes>(words: impl Iterator<Item = &'bytes [u8]>) -> BString {
    let mut result = Vec::new();
    for word in words {
        if !result.is_empty() {
            result.push(b' ');
        }
        result.extend_from_slice(word);
    }
    result.into()
}

/// One list or map edit: `!*` clears, `!name` removes, anything else adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListOp<'bytes> {
    Clear,
    Remove(&'bytes [u8]),
    Push(&'bytes [u8]),
}

impl<'bytes> ListOp<'bytes> {
    pub(super) fn parse(value: &'bytes [u8]) -> Self {
        if value == b"!*" {
            Self::Clear
        } else if let Some(value) = value.strip_prefix(b"!") {
            Self::Remove(value)
        } else {
            Self::Push(value)
        }
    }
}

pub(super) fn update_list<'bytes>(
    list: &mut Vec<BString>,
    args: impl Iterator<Item = &'bytes [u8]>,
) {
    for value in args {
        match ListOp::parse(value) {
            ListOp::Clear => list.clear(),
            ListOp::Remove(value) => list.retain(|item| item.as_slice() != value),
            ListOp::Push(value) => list.push(value.into()),
        }
    }
}

fn update_map<'bytes>(
    map: &mut BTreeMap<BString, Vec<BString>>,
    key: &[u8],
    args: impl Iterator<Item = &'bytes [u8]>,
) {
    match ListOp::parse(key) {
        ListOp::Clear => map.clear(),
        ListOp::Remove(key) => {
            map.remove(key);
        }
        ListOp::Push(key) => {
            let values = args.map(BString::from).collect();
            if let Some(existing) = map.get_mut(key) {
                *existing = values;
            } else {
                map.insert(key.into(), values);
            }
        }
    }
}

fn finalize(config: &mut BuildConfig) {
    for list in [
        &mut config.preinstall,
        &mut config.vminstall,
        &mut config.required,
        &mut config.support,
        &mut config.keep,
        &mut config.runscripts,
        &mut config.ignorerebuild,
    ] {
        *list = unify(mem::take(list));
    }
    infer_types(config);
    init_helper_maps(config);

    let key = b"system-packages:repo-creation";
    if !config.substitute.contains_key(key.as_slice()) {
        let defaults = match config.binarytype.as_slice() {
            b"rpm" => default_substitute(b"system-packages:repo-creation:rpm"),
            b"deb" => default_substitute(b"system-packages:repo-creation:deb"),
            b"arch" => default_substitute(b"system-packages:repo-creation:arch"),
            b"apk" => default_substitute(b"system-packages:repo-creation:apk"),
            _ => &[],
        };
        if !defaults.is_empty() {
            config.substitute.insert(
                key.as_slice().into(),
                defaults.iter().copied().map(BString::from).collect(),
            );
        }
    }
    for (key, replacements) in &mut config.substitute {
        *replacements = unify(mem::take(replacements));
        let versioned = replacements
            .iter_mut()
            .map(|name| {
                let inherit_version = name.last() == Some(&b'=');
                if inherit_version {
                    name.pop();
                }
                (name.clone(), inherit_version)
            })
            .collect();
        config.substitute_vers.insert(key.clone(), versioned);
    }
    add_raw_macros(&mut config.macros, config.rawmacros.as_ref());
}

fn infer_types(config: &mut BuildConfig) {
    if truthy(config.recipe_type.as_ref()) && truthy(config.binarytype.as_ref()) {
        return;
    }
    let has_package = |package: &[u8]| {
        config
            .preinstall
            .iter()
            .any(|pkg| pkg.as_slice() == package)
    };
    let (guessed_recipe, guessed_binary): (&[u8], &[u8]) = if has_package(b"rpm") {
        (b"spec", b"rpm")
    } else if has_package(b"debianutils") {
        (b"dsc", b"deb")
    } else if has_package(b"pacman") {
        (b"arch", b"arch")
    } else if has_package(b"apk-tools") {
        (b"apk", b"UNDEFINED")
    } else {
        (b"UNDEFINED", b"UNDEFINED")
    };
    if !truthy(config.recipe_type.as_ref()) {
        config.recipe_type = guessed_recipe.into();
    }
    if !truthy(config.binarytype.as_ref()) {
        config.binarytype = match config.recipe_type.as_slice() {
            b"spec" => "rpm".into(),
            b"dsc" | b"collax" | b"livebuild" => "deb".into(),
            b"arch" => "arch".into(),
            b"apk" => "apk".into(),
            b"snapcraft" | b"appimage" | b"docker" | b"fissile" | b"kiwi" | b"mkosi" => {
                guessed_binary.into()
            }
            _ => "UNDEFINED".into(),
        };
    }
}

fn init_helper_maps(config: &mut BuildConfig) {
    config.preferh.extend(config.prefer.iter().cloned());
    for value in &config.ignore {
        if !value.contains(&b':') {
            config.ignoreh.insert(value.clone());
            continue;
        }
        let mut parts = split_pair_list(value.as_ref());
        if let Some(package) = parts.next() {
            for dependency in parts {
                let mut entry = Vec::with_capacity(package.len() + 1 + dependency.len());
                entry.extend_from_slice(package);
                entry.push(b':');
                entry.extend_from_slice(dependency);
                config.ignoreh.insert(entry.into());
            }
        }
    }
    for value in &config.conflict {
        let mut parts = split_pair_list(value.as_ref()).peekable();
        if let Some(package) = parts.next() {
            if parts.peek().is_none() && truthy(package) {
                config
                    .conflicth
                    .entry(":".into())
                    .or_default()
                    .push(package.into());
            }
            for other in parts {
                config
                    .conflicth
                    .entry(package.into())
                    .or_default()
                    .push(other.into());
                config
                    .conflicth
                    .entry(other.into())
                    .or_default()
                    .push(package.into());
            }
        }
    }
    for values in config.conflicth.values_mut() {
        *values = unify(mem::take(values));
    }

    let modules: BTreeSet<_> = config
        .expandflags
        .iter()
        .filter_map(|flag| flag.strip_prefix(b"module:"))
        .collect();
    if !modules.is_empty() {
        config.modules = Some(modules.into_iter().map(BString::from).collect());
    }
    config.expandflag_values = flag_values(&config.expandflags);
    config.buildflag_values = flag_values(&config.buildflags);
    config.publishflag_values = flag_values(&config.publishflags);
}

fn split_pair_list(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let separator = |&byte: &u8| matches!(byte, b':' | b',');
    // Perl retains empty internal fields but discards all empty trailing fields.
    let end = bytes
        .iter()
        .rposition(|b| !separator(b))
        .map_or(0, |i| i + 1);
    bytes[..end].split(separator)
}

fn flag_values(flags: &[BString]) -> BTreeMap<BString, FlagValue> {
    flags
        .iter()
        .map(|flag| {
            if let Some(colon) = flag.iter().position(|&b| b == b':').filter(|&i| i > 0) {
                (
                    flag[..colon].into(),
                    FlagValue::Value(flag[colon + 1..].into()),
                )
            } else {
                (flag.clone(), FlagValue::Enabled)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::ListField;

    #[test]
    fn list_field_keywords_round_trip() {
        for field in ListField::ALL {
            assert_eq!(ListField::parse(field.keyword()), Some(field));
        }
    }
}
