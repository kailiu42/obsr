use std::cell::OnceCell;

use axum::http::{Method, StatusCode, Uri};
use url::form_urlencoded;

use crate::error::ApiError;

pub(crate) const PERSON: &str = "/person";
pub(crate) const GROUP: &str = "/group";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Exact(&'static str),
    ItemBelow(&'static str),
}

impl Path {
    fn matches(self, path: &str) -> bool {
        match self {
            Self::Exact(expected) => path == expected,
            Self::ItemBelow(parent) => path
                .strip_prefix(parent)
                .and_then(|suffix| suffix.strip_prefix('/'))
                .is_some_and(|segment| !segment.is_empty() && !segment.contains('/')),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Register,
    ChangePassword,
    AccountChange,
    GroupChange,
}

impl Command {
    fn reject(self) -> ApiError {
        let summary = match self {
            Self::Register => "Register with your identity provider (IdP).",
            Self::ChangePassword => "Change your password at your identity provider (IdP).",
            Self::AccountChange => "Manage accounts through your identity provider (IdP).",
            Self::GroupChange => "Manage groups through your identity provider (IdP).",
        };
        ApiError::new(StatusCode::FORBIDDEN, "unsupported", summary)
    }
}

struct Entry {
    method: Method,
    path: Path,
    // None means this legacy endpoint does not constrain the query string.
    cmd: Option<&'static str>,
    command: Command,
}

const fn entry(method: Method, path: Path, cmd: Option<&'static str>, command: Command) -> Entry {
    Entry {
        method,
        path,
        cmd,
        command,
    }
}

const PERSON_ITEM: Path = Path::ItemBelow(PERSON);
const GROUP_ITEM: Path = Path::ItemBelow(GROUP);
const LEGACY_REGISTRATION: Path = Path::Exact("/person/register");
const LEGACY_PASSWORD: Path = Path::Exact("/person/changepasswd");

// Legacy paths take precedence over item commands, but only for their listed methods.
static COMMANDS: &[Entry] = &[
    entry(
        Method::POST,
        Path::Exact(PERSON),
        Some("register"),
        Command::Register,
    ),
    entry(Method::POST, LEGACY_REGISTRATION, None, Command::Register),
    entry(Method::PUT, LEGACY_REGISTRATION, None, Command::Register),
    entry(Method::POST, LEGACY_PASSWORD, None, Command::ChangePassword),
    entry(Method::PUT, LEGACY_PASSWORD, None, Command::ChangePassword),
    entry(
        Method::POST,
        PERSON_ITEM,
        Some("change_password"),
        Command::ChangePassword,
    ),
    entry(
        Method::POST,
        PERSON_ITEM,
        Some("lock"),
        Command::AccountChange,
    ),
    entry(
        Method::POST,
        PERSON_ITEM,
        Some("delete"),
        Command::AccountChange,
    ),
    entry(Method::PUT, GROUP_ITEM, None, Command::GroupChange),
    entry(Method::DELETE, GROUP_ITEM, None, Command::GroupChange),
    entry(
        Method::POST,
        GROUP_ITEM,
        Some("add_user"),
        Command::GroupChange,
    ),
    entry(
        Method::POST,
        GROUP_ITEM,
        Some("remove_user"),
        Command::GroupChange,
    ),
    entry(
        Method::POST,
        GROUP_ITEM,
        Some("set_email"),
        Command::GroupChange,
    ),
];

fn lookup(method: &Method, path: &str, query: Option<&str>) -> Option<Command> {
    let cmd = OnceCell::new();
    COMMANDS
        .iter()
        .find(|entry| {
            if entry.method != *method || !entry.path.matches(path) {
                return false;
            }
            let Some(expected) = entry.cmd else {
                return true;
            };
            let actual = cmd.get_or_init(|| {
                query.and_then(|query| {
                    form_urlencoded::parse(query.as_bytes())
                        .filter_map(|(key, value)| (key == "cmd").then_some(value))
                        .last()
                })
            });
            actual.as_deref() == Some(expected)
        })
        .map(|entry| entry.command)
}

pub(crate) fn is_public_registration(method: &Method, path: &str, query: Option<&str>) -> bool {
    lookup(method, path, query) == Some(Command::Register)
}

pub(crate) fn rejection(method: &Method, uri: &Uri) -> Option<ApiError> {
    lookup(method, uri.path(), uri.query()).map(Command::reject)
}

pub(crate) fn idp_managed_account() -> ApiError {
    Command::AccountChange.reject()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_command_has_a_unique_key() {
        for (index, entry) in COMMANDS.iter().enumerate() {
            assert!(
                !COMMANDS[..index].iter().any(|other| {
                    entry.method == other.method
                        && entry.path == other.path
                        && entry.cmd == other.cmd
                }),
                "duplicate command table entry at index {index}"
            );
        }
    }

    #[test]
    fn registration_exceptions_match_only_registration_commands() {
        for (method, path, query, public) in [
            (Method::POST, "/person", Some("%63md=%72egister"), true),
            (Method::POST, "/person/register", Some("cmd=lock"), true),
            (Method::PUT, "/person/register", None, true),
            (Method::POST, "/person", None, false),
            (
                Method::POST,
                "/person",
                Some("cmd=register&cmd=lock"),
                false,
            ),
            (Method::POST, "/person", Some("cmd[]=register"), false),
            (Method::POST, "/person/alice", Some("cmd=register"), false),
            (Method::GET, "/person/register", None, false),
            (Method::POST, "/person/register/group", None, false),
            (Method::POST, "/person/%72egister", None, false),
            (
                Method::POST,
                "/person/changepasswd",
                Some("cmd=register"),
                false,
            ),
            (Method::POST, "/group/team", Some("cmd=register"), false),
        ] {
            assert_eq!(
                is_public_registration(&method, path, query),
                public,
                "{method} {path} {query:?}",
            );
        }
    }

    #[test]
    fn command_dispatch_covers_account_and_group_changes() {
        for (method, path, query, command) in [
            (
                Method::POST,
                "/person/alice",
                Some("cmd=change_password"),
                Command::ChangePassword,
            ),
            (
                Method::POST,
                "/person/changepasswd",
                None,
                Command::ChangePassword,
            ),
            (
                Method::PUT,
                "/person/changepasswd",
                None,
                Command::ChangePassword,
            ),
            (
                Method::POST,
                "/person/alice",
                Some("cmd=lock"),
                Command::AccountChange,
            ),
            (
                Method::POST,
                "/person/alice",
                Some("cmd=delete"),
                Command::AccountChange,
            ),
            (Method::PUT, "/group/team", None, Command::GroupChange),
            (Method::DELETE, "/group/team", None, Command::GroupChange),
            (
                Method::POST,
                "/group/team",
                Some("cmd=add_user"),
                Command::GroupChange,
            ),
            (
                Method::POST,
                "/group/team",
                Some("cmd=remove_user"),
                Command::GroupChange,
            ),
            (
                Method::POST,
                "/group/team",
                Some("cmd=set_email"),
                Command::GroupChange,
            ),
        ] {
            assert!(
                lookup(&method, path, query) == Some(command),
                "{method} {path} {query:?}",
            );
        }
        assert!(lookup(&Method::POST, "/group/team", Some("cmd=lock")).is_none());
        assert!(lookup(&Method::POST, "/person", Some("cmd=lock")).is_none());
        assert!(lookup(&Method::PUT, "/person/alice", None).is_none());
    }
}
