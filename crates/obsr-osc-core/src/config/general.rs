use std::borrow::Cow;
use std::ffi::OsString;

use super::options::{Overrides, Values};
use super::{ConfigError, paths};

/// Host-independent options controlling checkout layout, status, and output.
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
            overrides.get(key).map(Cow::Borrowed).or_else(|| {
                paths::env_text(get_env, &format!("OSC_{}", key.to_ascii_uppercase()))
                    .map(Cow::Owned)
                    .or_else(|| section.get(key).map(Cow::Borrowed))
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
        lists!(exclude_glob, exclude_files, include_files);
        if let Some(value) = get("project_separator") {
            options.project_separator = value.into_owned();
        }
        flags!(
            checkout_no_colon,
            checkout_rooted,
            do_package_tracking,
            status_mtime_heuristic,
            linkcontrol,
            buildlog_strip_time,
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
