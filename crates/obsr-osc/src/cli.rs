use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;

use crate::commands;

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
    #[arg(short, long, global = true)]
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
    /// Write directly to stdout rather than using a pager.
    #[arg(long, global = true)]
    pub no_pager: bool,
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
    /// Check out a project, package, or source file.
    #[command(visible_alias = "co")]
    Checkout(commands::checkout::Args),
    /// Update a working copy from the server.
    #[command(visible_alias = "up")]
    Update(commands::update::Args),
    /// Schedule local files or packages for addition.
    Add(commands::add::Args),
    /// Schedule local files or packages for removal.
    #[command(name = "rm", visible_aliases = ["delete", "del", "remove"])]
    Remove(commands::remove::Args),
    /// Show working-copy status.
    #[command(visible_alias = "st")]
    Status(commands::status::Args),
    /// Show source differences.
    #[command(visible_alias = "di")]
    Diff(commands::diff::Args),
    /// Compare with a linked package.
    #[command(name = "ldiff", visible_alias = "linkdiff")]
    LinkDiff(commands::diff::Args),
    /// Compare package source revisions on the server.
    Rdiff(commands::collaboration::rdiff::RdiffArgs),
    /// Copy the sources of a package.
    Copypac(commands::collaboration::copy::CopyArgs),
    /// Link a package to another package's sources.
    Linkpac(commands::collaboration::descriptors::LinkArgs),
    /// Branch a package for independent development.
    Branch(commands::collaboration::branch::BranchArgs),
    /// Branch a package and check it out.
    #[command(name = "branchco", visible_aliases = ["bco", "getpac"])]
    BranchCheckout(commands::collaboration::branch::BranchArgs),
    /// Aggregate binaries built by another package.
    Aggregatepac(commands::collaboration::descriptors::AggregateArgs),
    /// Commit changes to the server.
    #[command(visible_aliases = ["ci", "checkin"])]
    Commit(commands::commit::Args),
    /// Run or manage source services.
    Service(commands::service::Args),
    /// List projects, packages, or files.
    #[command(visible_alias = "ls")]
    List(commands::list::Args),
    /// List detailed source file information.
    #[command(name = "ll")]
    LongList(commands::list::Args),
    /// List detailed source file information with expanded links.
    #[command(name = "lL", visible_alias = "LL")]
    ExpandedList(commands::list::Args),
    /// Print the contents of a package source file.
    Cat(commands::cat::Args),
    /// View a package source file in a pager.
    Less(commands::cat::Args),
    /// Print a package source file with revision annotations.
    Blame(commands::cat::Args),
    /// Read or edit OBS metadata.
    Meta(commands::meta::Args),
    /// Inspect or change build policy flags.
    Flag(commands::flag::Args),
    /// Manage Yocto configuration, synchronization, planning, and attribution.
    Yocto(commands::yocto::Args),
    /// Show or change a project's SCC build policy.
    SccPolicy(commands::scc_policy::Args),
    /// Search projects, packages, or published binaries.
    #[command(visible_alias = "se")]
    Search(commands::search::SearchArgs),
    /// Search published binaries.
    Bse(commands::search::SearchArgs),
    /// Manage or trigger an operation token.
    Token(commands::token::TokenArgs),
    /// Show build results for a package or project.
    #[command(visible_alias = "r")]
    Results(commands::results::Args),
    /// Show build results for a project.
    #[command(name = "prjresults", visible_alias = "pr")]
    ProjectResults(commands::results::Args),
    /// Show a package's build log.
    #[command(visible_aliases = ["bl", "rbl", "rbuildlog", "remotebuildlog"])]
    Buildlog(commands::buildlog::Args),
    /// Show the end of a package's build log.
    #[command(name = "buildlogtail", visible_aliases = ["blt", "rblt", "rbuildlogtail", "remotebuildlogtail"])]
    BuildlogTail(commands::buildlog::Args),
    /// Request that the server rebuild a package.
    #[command(visible_alias = "rebuildpac")]
    Rebuild(commands::rebuild::Args),
    /// Build a package locally with a native Linux backend.
    ///
    /// Podman is the default when policy permits it. On x86_64 Linux, KVM
    /// supports RPM, Debian, Arch, and Alpine. The project controls the entire
    /// guest. Offline KVM builds require the same verified boot composition as
    /// an earlier online build; a mismatch requires an online rebuild.
    Build(commands::build::Args),
    /// Enter a registered native build root.
    ///
    /// KVM reentry uses the root's frozen boot inputs. The project controls
    /// the entire guest.
    Chroot(commands::build::Args),
    /// Print build dependencies and build information as XML.
    Buildinfo(commands::buildinfo::Args),
    /// Print the expanded build configuration.
    Buildconfig(commands::buildconfig::Args),
    /// Download build artifacts from a repository.
    Getbinaries(commands::getbinaries::Args),
    /// Show or manage the project signing key.
    Signkey(commands::signkey::Args),
    /// List or change maintainers and bugowners.
    Maintainer(commands::maintainer::Args),
    /// Delete a remote package or project.
    Rdelete(commands::rdelete::Args),
    /// Delete a remote project.
    Deleteprj(commands::rdelete::Args),
    /// Show the identity of one or more OBS users.
    #[command(visible_aliases = ["who", "user"])]
    Whois(commands::whois::Args),
}

impl Command {
    pub(crate) fn working_path(&self) -> Option<&Path> {
        let paths = match self {
            Self::Add(args) => &args.paths,
            Self::Commit(args) => &args.paths,
            Self::Diff(args) => return args.working_path(false),
            Self::LinkDiff(args) => return args.working_path(true),
            Self::Remove(args) => &args.paths,
            Self::Status(args) => &args.paths,
            Self::Update(args) => &args.paths,
            _ => return None,
        };
        paths.first().map(PathBuf::as_path)
    }

    pub(crate) fn uses_osc_output(&self) -> bool {
        !matches!(self, Self::Api(_) | Self::Login { .. } | Self::Logout)
    }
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
