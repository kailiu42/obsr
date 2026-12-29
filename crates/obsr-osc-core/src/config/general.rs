use std::borrow::Cow;
use std::ffi::OsString;

use super::options::{Overrides, Values};
use super::{ConfigError, paths};

/// Host-independent options controlling checkout layout, local builds, status, and output.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct GeneralOptions {
    /// Patterns ignored when scanning untracked files.
    pub exclude_glob: Vec<String>,
    /// Patterns always skipped during checkout or update.
    pub exclude_files: Vec<String>,
    /// Patterns selected for checkout when this list is nonempty.
    pub include_files: Vec<String>,
    /// Split project names into nested directories.
    pub checkout_no_colon: bool,
    /// String that replaces colons in a checkout directory.
    pub project_separator: String,
    /// Place checkouts outside an existing package or project.
    pub checkout_rooted: bool,
    /// Record checked-out packages in the parent project.
    pub do_package_tracking: bool,
    /// Treat changed file mtimes as evidence of local modification.
    pub status_mtime_heuristic: bool,
    /// Preserve link configuration when committing a linked checkout.
    pub linkcontrol: bool,
    /// Remove timestamps prefixed to build log lines.
    pub buildlog_strip_time: bool,
    /// Preferred repository when no local build target is specified.
    pub build_repository: String,
    /// Path template for the local build root.
    pub build_root: String,
    /// Retired external build command. Recognized for configuration migration only.
    pub build_cmd: String,
    /// Retired external build VM type. Recognized for configuration migration only.
    pub build_type: String,
    /// Path template for downloaded dependencies and local build metadata.
    pub package_cache_dir: String,
    /// Retired external build privilege wrapper. Recognized for configuration migration only.
    pub su_wrapper: String,
    /// Skip checking downloaded package signatures, but not package integrity or TLS.
    pub no_verify: bool,
    /// Check for local source services before committing.
    pub local_service_run: bool,
    /// Whether pending request checks are wanted, when supported by the CLI tier.
    pub check_for_request_on_action: bool,
    /// Include additional status and result detail.
    pub verbose: bool,
    /// Suppress nonessential output.
    pub quiet: bool,
}

impl Default for GeneralOptions {
    fn default() -> Self {
        Self {
            exclude_glob: [
                ".osc",
                "CVS",
                ".svn",
                ".*",
                "_linkerror",
                "*~",
                "#*#",
                "*.orig",
                "*.bak",
                "*.changes.vctmp.*",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            exclude_files: Vec::new(),
            include_files: Vec::new(),
            checkout_no_colon: false,
            project_separator: ":".into(),
            checkout_rooted: false,
            do_package_tracking: true,
            status_mtime_heuristic: false,
            linkcontrol: false,
            buildlog_strip_time: false,
            build_repository: "openSUSE_Factory".into(),
            build_root: "/var/tmp/build-root%(dash_user)s/%(repo)s-%(arch)s".into(),
            build_cmd: "/usr/bin/build".into(),
            build_type: String::new(),
            package_cache_dir: "/var/tmp/osbuild-packagecache".into(),
            su_wrapper: "sudo".into(),
            no_verify: false,
            local_service_run: true,
            check_for_request_on_action: true,
            verbose: false,
            quiet: false,
        }
    }
}

impl GeneralOptions {
    pub(super) fn load(
        section: Values<'_>,
        overrides: &Overrides<'_>,
        get_env: &impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, ConfigError> {
        let get = |key: &str| {
            let config_key = match key {
                "build_cmd" => "build-cmd",
                "build_root" => "build-root",
                "build_type" => "build-type",
                "no_verify" => "no-verify",
                "package_cache_dir" => "packagecachedir",
                "su_wrapper" => "su-wrapper",
                _ => key,
            };
            overrides
                .get(key)
                .or_else(|| overrides.get(config_key))
                .map(Cow::Borrowed)
                .or_else(|| {
                    paths::env_text(get_env, &format!("OSC_{}", key.to_ascii_uppercase()))
                        .map(Cow::Owned)
                        .or_else(|| {
                            section
                                .get(config_key)
                                .or_else(|| section.get(key))
                                .map(Cow::Borrowed)
                        })
                })
        };
        let mut options = Self::default();
        macro_rules! lists {
            ($($key:ident),+ $(,)?) => {$(
                if let Some(value) = get(stringify!($key)) {
                    options.$key = value.split_whitespace().map(str::to_owned).collect();
                }
            )+};
        }
        macro_rules! flags {
            ($($key:ident),+ $(,)?) => {$(
                if let Some(value) = get(stringify!($key)) {
                    options.$key = bool_option(&value).ok_or_else(|| ConfigError::InvalidOption {
                        host: "[general]".into(),
                        option: stringify!($key),
                        expected: "a boolean",
                    })?;
                }
            )+};
        }
        macro_rules! strings {
            ($($key:ident),+ $(,)?) => {$(
                if let Some(value) = get(stringify!($key)) {
                    options.$key = value.into_owned();
                }
            )+};
        }
        lists!(exclude_glob, exclude_files, include_files);
        strings!(
            project_separator,
            build_repository,
            build_root,
            build_cmd,
            build_type,
            package_cache_dir,
            su_wrapper,
        );
        flags!(
            checkout_no_colon,
            checkout_rooted,
            do_package_tracking,
            status_mtime_heuristic,
            linkcontrol,
            buildlog_strip_time,
            no_verify,
            local_service_run,
            check_for_request_on_action,
            verbose,
            quiet,
        );
        Ok(options)
    }
}

pub(super) fn is_known(key: &str) -> bool {
    matches!(
        key,
        "exclude_glob"
            | "exclude_files"
            | "include_files"
            | "checkout_no_colon"
            | "project_separator"
            | "checkout_rooted"
            | "do_package_tracking"
            | "status_mtime_heuristic"
            | "linkcontrol"
            | "buildlog_strip_time"
            | "build_repository"
            | "build_root"
            | "build_cmd"
            | "build_type"
            | "package_cache_dir"
            | "packagecachedir"
            | "su_wrapper"
            | "no_verify"
            | "local_service_run"
            | "check_for_request_on_action"
            | "verbose"
            | "quiet"
    )
}

fn bool_option(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "on" | "true" => Some(true),
        "0" | "no" | "off" | "false" => Some(false),
        _ => None,
    }
}
