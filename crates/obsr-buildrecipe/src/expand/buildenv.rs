use std::{borrow::Cow, collections::BTreeSet};

use bstr::BString;

use crate::prjconf::{BuildConfig, default_substitute};

use super::{
    request::{ExpandRequest, concat},
    solver::{DepExpander, ExpandError, Expansion},
};

/// How the preinstall-expansion phase treats virtual machine packages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum VmInstallExpansion {
    /// Resolve VM installs against the expanded preinstall set.
    #[default]
    Enabled,
    /// Keep the upstream `expandpreinstalls_error` marker in the VM install list.
    Disabled,
}

/// Build and rebuild dependency policy over a replaceable expansion engine.
#[derive(Debug)]
pub struct BuildEnv<'a, E> {
    config: &'a BuildConfig,
    expander: E,
    installs: Option<Installs>,
    vm_expansion: VmInstallExpansion,
}

#[derive(Debug, Default)]
struct Installs {
    pre: Vec<BString>,
    vm: Vec<BString>,
}

const DIRECT_END: &[u8] = b"--directdepsend--";
const NATIVE: &[u8] = b"--extractnative--";
const INSTALL_ERROR: &str = "expandpreinstalls_error";

impl<'a, E: DepExpander> BuildEnv<'a, E> {
    /// Bind an expansion engine and immutable project configuration.
    #[must_use]
    pub fn new(config: &'a BuildConfig, expander: E) -> Self {
        Self {
            config,
            expander,
            installs: None,
            vm_expansion: VmInstallExpansion::Enabled,
        }
    }

    /// Set the VM install policy before build environment expansion.
    #[must_use]
    pub fn with_vm_install_expansion(mut self, policy: VmInstallExpansion) -> Self {
        if self.vm_expansion != policy {
            self.vm_expansion = policy;
            self.installs = None;
        }
        self
    }

    /// Resolve the packages used for the build, including applicable base packages.
    ///
    /// # Errors
    ///
    /// Returns the preinstall or dependency expansion diagnostics on failure.
    pub fn get_build(&mut self, subpackages: &[BString], request: &ExpandRequest) -> Expansion {
        self.expand_preinstalls()?;
        let config = self.config;
        let build_type = config.recipe_type.as_slice();
        let mut args = args_without_extract(request);
        let key = if build_type == b"mkosi" {
            concat(&[b"build-packages:mkosi:", &config.binarytype])
        } else {
            concat(&[b"build-packages:", build_type])
        };
        if let Some(custom) = config.substitute.get(&key) {
            args.extend(custom.iter().cloned());
        } else {
            args.extend(default_substitute(&key).iter().copied().map(BString::from));
        }

        let no_base = matches!(build_type, b"docker" | b"mkosi")
            || build_type == b"kiwi" && self.flag(b"kiwi-nobasepackages");
        if build_type == b"kiwi" {
            args.retain(|dep| {
                !(dep.starts_with(b"kiwi-image:")
                    || no_base && dep.starts_with(b"kiwi-packagemanager:"))
            });
        }
        let mut negatives = negatives(&args);
        let deferred = take_deferred(&mut args);
        let (pre, _) = self.installs();
        let mut additional: Vec<_> = config.required.iter().chain(&config.support).collect();
        exclude_subpackages(
            config,
            pre,
            subpackages,
            &args,
            &mut negatives,
            &mut additional,
        );
        let negative_set = as_set(&negatives);
        args.retain(|dep| !negative_set.contains(dep.as_slice()));
        if !no_base {
            args.extend(pre.iter().cloned());
            args.extend(additional.into_iter().cloned());
            remove_excluded(&mut args, &negative_set);
        }
        let args = substitute_excluded(config, args, &negative_set);
        let deferred = substitute_excluded(config, deferred, &negative_set);
        self.expand_args(args, negatives, deferred, request.extract_native)
    }

    /// Resolve cross-build sysroot packages without adding target build base packages.
    ///
    /// # Errors
    ///
    /// Returns the dependency expansion diagnostics on failure.
    pub fn get_sysroot(&mut self, _subpackages: &[BString], request: &ExpandRequest) -> Expansion {
        let config = self.config;
        let mut args = args_without_extract(request);
        let negatives = negatives(&args);
        let negative_set = as_set(&negatives);
        let deferred = take_deferred(&mut args);
        if config
            .substitute
            .contains_key(b"sysroot-packages".as_slice())
        {
            args.insert(0, "sysroot-packages".into());
        }
        args.retain(|dep| !negative_set.contains(dep.as_slice()));
        let args = substitute_excluded(config, args, &negative_set);
        let deferred = substitute_excluded(config, deferred, &negative_set);
        self.expand_args(args, negatives, deferred, request.extract_native)
    }

    /// Resolve packages that affect rebuilds, omitting purely supportive base packages.
    ///
    /// # Errors
    ///
    /// Returns the preinstall or dependency expansion diagnostics on failure.
    pub fn get_deps(&mut self, subpackages: &[BString], request: &ExpandRequest) -> Expansion {
        self.expand_preinstalls()?;
        let config = self.config;
        let mut args = args_without_extract(request);
        let mut negatives = negatives(&args);
        let mut additional: Vec<_> = config.required.iter().collect();
        let (pre, _) = self.installs.as_ref().map_or(
            (config.preinstall.as_slice(), config.vminstall.as_slice()),
            |installs| (installs.pre.as_slice(), installs.vm.as_slice()),
        );
        exclude_subpackages(
            config,
            pre,
            subpackages,
            &args,
            &mut negatives,
            &mut additional,
        );
        let negative_set = as_set(&negatives);
        args.retain(|dep| !negative_set.contains(dep.as_slice()));
        args.extend(additional.into_iter().cloned());
        remove_excluded(&mut args, &negative_set);
        let args = substitute_excluded(config, args, &negative_set);
        let explicit = as_set(&args);
        let base = pre.iter().chain(&config.support);
        let hidden: BTreeSet<_> = base
            .clone()
            .filter(|p| !explicit.contains(p.as_slice()))
            .map(|p| p.as_slice())
            .collect();
        negatives.extend(config.ignorerebuild.iter().map(|p| concat(&[b"-", p])));
        if self.flag(b"ignorerebuildforsupport") {
            negatives.extend(base.map(|p| concat(&[b"-", p])));
        }
        let extract = request.extract_native;
        // Borrow just the engine so the cached preinstalls need not be copied.
        let request = combined_args(args, negatives, Vec::new(), extract);
        let mut result = self.expander.expand(config, &request)?;
        result.packages.retain(|p| !hidden.contains(p.as_slice()));
        Ok(result)
    }

    /// Resolve packages required to provision a distinct system build environment.
    ///
    /// `Ok(None)` means the ordinary build environment is used instead.
    ///
    /// # Errors
    ///
    /// Returns the preinstall or dependency expansion diagnostics on failure.
    pub fn get_sysbuild(
        &mut self,
        build_type: Option<&[u8]>,
        extra: &[BString],
    ) -> Result<Option<Vec<BString>>, ExpandError> {
        let config = self.config;
        let build_type = build_type
            .filter(|b| !b.is_empty() && *b != b"0")
            .unwrap_or(&config.recipe_type);
        let build_type = if build_type == b"kiwi" {
            b"kiwi-image".as_slice()
        } else {
            build_type
        };
        let engine = config
            .buildengine
            .as_ref()
            .map(|e| e.as_slice())
            .filter(|e| !e.is_empty() && *e != b"0")
            .or_else(|| {
                config
                    .buildflag(&concat(&[b"buildengine.", build_type]))
                    .map(|f| f.as_bytes())
            })
            .unwrap_or_default();
        let (system_type, legacy) = match (build_type, engine) {
            (b"spec", b"mock") => (b"mock".as_slice(), None),
            (b"dsc", b"debootstrap") => (b"debootstrap".as_slice(), None),
            (b"docker", b"podman") => (b"podman".as_slice(), None),
            (b"kiwi-image", _) => (build_type, Some(b"kiwi-setup:image".as_slice())),
            (b"kiwi-product", _) => (build_type, Some(b"kiwi-setup:product".as_slice())),
            (
                b"livebuild" | b"productcompose" | b"docker" | b"fissile" | b"deltarpm" | b"mkosi",
                _,
            ) => (build_type, None),
            _ => return Ok(None),
        };
        let key = if build_type == b"mkosi" {
            concat(&[b"system-packages:mkosi:", &config.binarytype])
        } else {
            concat(&[b"system-packages:", system_type])
        };
        let custom = config.substitute.get(&key).filter(|list| !list.is_empty());
        let mut args: Vec<_> = custom
            .or_else(|| {
                legacy
                    .and_then(|key| config.substitute.get(key))
                    .filter(|list| !list.is_empty())
            })
            .map_or_else(
                || {
                    default_substitute(&key)
                        .iter()
                        .copied()
                        .map(BString::from)
                        .collect()
                },
                Clone::clone,
            );
        if args.is_empty() {
            return Ok(None);
        }
        args.extend_from_slice(extra);
        self.expand_preinstalls()?;
        let negatives = negatives(&args);
        let negative_set = as_set(&negatives);
        args.retain(|dep| !negative_set.contains(dep.as_slice()));
        args.extend_from_slice(self.installs().0);
        args.extend_from_slice(&config.required);
        if matches!(build_type, b"kiwi-image" | b"kiwi-product") {
            args.extend_from_slice(&config.support);
        }
        let mut args = config.substitute_dependencies(args);
        args.retain(|dep| !negative_set.contains(dep.as_slice()));
        let mut packages = self
            .expand_args(args, negatives, Vec::new(), false)?
            .packages;
        let mut installed = as_set(&packages);
        let additional: Vec<_> = self
            .installs()
            .0
            .iter()
            .filter(|p| installed.insert(p.as_slice()))
            .collect();
        packages.extend(additional.into_iter().cloned());
        Ok(Some(packages))
    }

    /// Return effective preinstalls, or the upstream error marker if expansion failed.
    pub fn get_preinstalls(&mut self) -> Cow<'_, [BString]> {
        if self.expand_preinstalls().is_err() {
            Cow::Owned(vec![INSTALL_ERROR.into()])
        } else {
            Cow::Borrowed(self.installs().0)
        }
    }

    /// Return effective VM installs, or the upstream error marker if expansion failed.
    pub fn get_vminstalls(&mut self) -> Cow<'_, [BString]> {
        if self.expand_preinstalls().is_err() {
            Cow::Owned(vec![INSTALL_ERROR.into()])
        } else {
            Cow::Borrowed(self.installs().1)
        }
    }

    /// Return packages whose scripts run during installation.
    #[must_use]
    pub fn get_runscripts(&self) -> &[BString] {
        &self.config.runscripts
    }

    fn expand_preinstalls(&mut self) -> Result<(), ExpandError> {
        if self.installs.is_some() || !self.flag(b"preinstallexpand") {
            return Ok(());
        }
        let config = self.config;
        let mut installs = Installs::default();
        if !config.preinstall.is_empty() {
            let request = ExpandRequest::from_args(&config.preinstall);
            installs.pre = self
                .expander
                .expand(config, &request)
                .map_err(|error| scoped_error(b"preinstalls: ", &error))?
                .packages;
            installs.pre.sort_unstable();
        }
        if self.vm_expansion == VmInstallExpansion::Disabled {
            installs.vm.push(INSTALL_ERROR.into());
        } else if !config.vminstall.is_empty() {
            let pre = as_set(&installs.pre);
            let vm = as_set(&config.vminstall);
            let pre_neg = config
                .preinstall
                .iter()
                .filter(|p| p.strip_prefix(b"-").is_some_and(|name| !vm.contains(name)));
            let args = installs.pre.iter().chain(pre_neg).chain(&config.vminstall);
            let request = ExpandRequest::from_args(args);
            installs.vm = self
                .expander
                .expand(config, &request)
                .map_err(|error| scoped_error(b"vminstalls: ", &error))?
                .packages;
            installs.vm.retain(|p| !pre.contains(p.as_slice()));
            installs.vm.sort_unstable();
        }
        self.installs = Some(installs);
        Ok(())
    }

    fn installs(&self) -> (&[BString], &[BString]) {
        self.installs.as_ref().map_or(
            (
                self.config.preinstall.as_slice(),
                self.config.vminstall.as_slice(),
            ),
            |installs| (installs.pre.as_slice(), installs.vm.as_slice()),
        )
    }

    fn flag(&self, name: &[u8]) -> bool {
        self.config
            .expandflag(name)
            .is_some_and(|flag| flag.is_truthy())
    }

    fn expand_args(
        &mut self,
        args: Vec<BString>,
        negatives: Vec<BString>,
        deferred: Vec<BString>,
        extract: bool,
    ) -> Expansion {
        self.expander.expand(
            self.config,
            &combined_args(args, negatives, deferred, extract),
        )
    }
}

fn combined_args(
    mut args: Vec<BString>,
    negatives: Vec<BString>,
    deferred: Vec<BString>,
    extract: bool,
) -> ExpandRequest {
    if extract {
        args.insert(0, NATIVE.into());
    }
    args.extend(negatives);
    if !deferred.is_empty() {
        args.push(DIRECT_END.into());
        args.extend(deferred);
    }
    ExpandRequest::from_args(args)
}

fn args_without_extract(request: &ExpandRequest) -> Vec<BString> {
    let mut args = request.to_upstream_args();
    if request.extract_native {
        args.remove(0);
    }
    args
}

fn negatives(args: &[BString]) -> Vec<BString> {
    args.iter()
        .filter(|arg| arg.starts_with(b"-"))
        .cloned()
        .collect()
}

fn take_deferred(args: &mut Vec<BString>) -> Vec<BString> {
    let Some(index) = args.iter().position(|arg| arg == DIRECT_END) else {
        return Vec::new();
    };
    let deferred = args
        .drain(index + 1..)
        .filter(|arg| !arg.starts_with(b"-"))
        .collect();
    args.pop();
    deferred
}

fn substitute_excluded(
    config: &BuildConfig,
    args: Vec<BString>,
    excluded: &BTreeSet<&[u8]>,
) -> Vec<BString> {
    let mut args = config.substitute_dependencies(args);
    remove_excluded(&mut args, excluded);
    args
}

fn exclude_subpackages(
    config: &BuildConfig,
    pre: &[BString],
    subpackages: &[BString],
    direct: &[BString],
    negatives: &mut Vec<BString>,
    additional: &mut Vec<&BString>,
) {
    if config.keep.is_empty() {
        let subpackages = as_set(subpackages);
        additional.retain(|pkg| !subpackages.contains(pkg.as_slice()));
    } else {
        let keep: BTreeSet<_> = direct
            .iter()
            .chain(&config.keep)
            .chain(pre)
            .map(|arg| arg.as_slice())
            .collect();
        negatives.extend(
            subpackages
                .iter()
                .filter(|p| !keep.contains(p.as_slice()))
                .map(|p| concat(&[b"-", p])),
        );
    }
}

fn remove_excluded(args: &mut Vec<BString>, excludes: &BTreeSet<&[u8]>) {
    if !excludes.is_empty() {
        let excluded_names: BTreeSet<_> = excludes
            .iter()
            .filter_map(|arg| arg.strip_prefix(b"-"))
            .collect();
        args.retain(|arg| !excluded_names.contains(arg.as_slice()));
    }
}

fn as_set(values: &[BString]) -> BTreeSet<&[u8]> {
    values.iter().map(|arg| arg.as_slice()).collect()
}

fn scoped_error(prefix: &[u8], error: &ExpandError) -> ExpandError {
    let first = error
        .diagnostics
        .first()
        .map_or(b"".as_slice(), |d| d.as_slice());
    ExpandError {
        diagnostics: vec![concat(&[prefix, first])],
    }
}
