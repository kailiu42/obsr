use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::ConfigError;

pub(super) fn process_env(key: &str) -> Option<OsString> {
    env::var_os(key).or_else(|| {
        if key == "HOME" {
            env::home_dir().map(PathBuf::into_os_string)
        } else {
            None
        }
    })
}

pub(super) fn env_text(env: &impl Fn(&str) -> Option<OsString>, key: &str) -> Option<String> {
    env(key)?.into_string().ok()
}

pub(super) fn read_config(
    explicit: Option<&Path>,
    env: &impl Fn(&str) -> Option<OsString>,
    warnings: &mut Vec<String>,
) -> Result<Option<(PathBuf, String)>, ConfigError> {
    let read = |path: PathBuf, required: bool| match fs::read_to_string(&path) {
        Ok(content) => Ok(Some((path, content))),
        Err(source) if source.kind() == ErrorKind::NotFound && !required => Ok(None),
        Err(source) => Err(ConfigError::Read { path, source }),
    };
    let env_path;
    let mut override_path = explicit;
    if override_path.is_none() {
        env_path = env("OSC_CONFIG");
        override_path = env_path.as_deref().map(Path::new);
    }
    if let Some(path) = override_path {
        // Upstream uses an empty override to disable reading configuration.
        return if path.as_os_str().is_empty() {
            Ok(None)
        } else {
            read(expand_home(path, env), true)
        };
    }

    let legacy = home(env).map(|path| path.join(".oscrc"));
    if let Some(xdg) = xdg_home(env, "XDG_CONFIG_HOME", ".config")
        && let Some((path, content)) = read(xdg.join("osc/oscrc"), false)?
    {
        if let Some(legacy) = legacy
            && fs::symlink_metadata(&legacy).is_ok()
        {
            warnings.push(format!(
                "multiple config files detected; ignoring '{}' and using '{}'",
                legacy.display(),
                path.display()
            ));
        }
        return Ok(Some((path, content)));
    }
    match legacy {
        Some(path) => read(path, false),
        None => Ok(None),
    }
}

pub(super) fn state_dir(env: &impl Fn(&str) -> Option<OsString>) -> PathBuf {
    xdg_home(env, "XDG_STATE_HOME", ".local/state").unwrap_or_else(|| PathBuf::from(".local/state"))
}

fn xdg_home(
    env: &impl Fn(&str) -> Option<OsString>,
    key: &str,
    home_suffix: &str,
) -> Option<PathBuf> {
    match env(key).filter(|value| !value.is_empty()) {
        Some(path) => Some(expand_home(Path::new(&path), env)),
        None => home(env).map(|path| path.join(home_suffix)),
    }
}

fn home(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    env("HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

pub(super) fn expand_home(path: &Path, env: &impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Ok(suffix) = path.strip_prefix("~")
        && let Some(home) = home(env)
    {
        return home.join(suffix);
    }
    path.to_owned()
}
