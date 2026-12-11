use std::fmt;

#[derive(Debug)]
pub(crate) struct CliError {
    pub code: u8,
    pub message: String,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub(crate) fn wrong_args(message: impl Into<String>) -> anyhow::Error {
    CliError {
        code: 2,
        message: message.into(),
    }
    .into()
}

pub(crate) use wrong_args as wrong_options;

pub(crate) fn failure(message: impl Into<String>) -> anyhow::Error {
    CliError {
        code: 1,
        message: message.into(),
    }
    .into()
}

pub(crate) fn silent_failure() -> anyhow::Error {
    failure("")
}
