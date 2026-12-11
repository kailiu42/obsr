use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;

#[derive(Parser)]
#[command(name = "osc", about = "Interact with an OBS server", version)]
pub(crate) struct Cli {
    /// OBS API URL or configured alias.
    #[arg(short = 'A', long, global = true)]
    pub apiurl: Option<String>,
    /// Read oscrc from this file.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Override an oscrc option (KEY=VALUE).
    #[arg(long, global = true)]
    pub setopt: Vec<String>,
    /// Show HTTP methods and status codes on stderr.
    #[arg(short = 'H', long, global = true)]
    pub http_debug: bool,
    /// Show additional HTTP metadata without exposing credentials.
    #[arg(long, global = true)]
    pub http_full_debug: bool,
    /// Show diagnostic events on stderr.
    #[arg(long, global = true)]
    pub debug: bool,
    /// Suppress informational command output.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,
    /// Show additional diagnostic messages.
    #[arg(short, long, global = true)]
    pub verbose: bool,
    /// Show the full error chain and a backtrace.
    #[arg(long, global = true)]
    pub traceback: bool,
    /// Use a private token file rather than the system keyring.
    #[arg(long, global = true)]
    pub no_keyring: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Sign in to the configured API using a device code.
    Login {
        /// Print a QR code in addition to the sign-in URL.
        #[arg(long)]
        qr: bool,
        /// Sign in again even if a usable session exists.
        #[arg(long)]
        force: bool,
    },
    /// Remove stored credentials and revoke the refresh token where supported.
    Logout,
    /// Issue an arbitrary request to the API.
    Api(ApiArgs),
}

#[derive(Args)]
pub(crate) struct ApiArgs {
    /// Specify the HTTP method (default: GET, or PUT for a file).
    #[arg(
        short = 'X',
        short_alias = 'm',
        long,
        value_enum,
        value_name = "HTTP_METHOD"
    )]
    pub method: Option<HttpMethod>,
    /// Edit the response in an editor and PUT the edited text.
    #[arg(short, long)]
    pub edit: bool,
    /// Send a string as the request body.
    #[arg(short, long, value_name = "STRING", conflicts_with = "file")]
    pub data: Option<String>,
    /// Upload the contents of this file.
    #[arg(short = 'T', short_alias = 'f', long, value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Add a request header; can be specified more than once.
    #[arg(short = 'a', long = "add-header", num_args = 2, value_names = ["NAME", "VALUE"])]
    pub headers: Vec<String>,
    /// An API-relative path or a full HTTP(S) URL.
    pub url: String,
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "UPPER")]
pub(crate) enum HttpMethod {
    Head,
    Get,
    Put,
    Post,
    Delete,
}

impl From<HttpMethod> for Method {
    fn from(method: HttpMethod) -> Self {
        match method {
            HttpMethod::Head => Self::HEAD,
            HttpMethod::Get => Self::GET,
            HttpMethod::Put => Self::PUT,
            HttpMethod::Post => Self::POST,
            HttpMethod::Delete => Self::DELETE,
        }
    }
}
