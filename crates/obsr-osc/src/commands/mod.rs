pub(crate) mod add;
mod api;
pub(crate) mod build;
pub(crate) mod buildconfig;
pub(crate) mod buildinfo;
pub(crate) mod buildlog;
pub(crate) mod cat;
pub(crate) mod checkout;
pub(crate) mod collaboration;
pub(crate) mod commit;
pub(crate) mod diff;
pub(crate) mod flag;
pub(crate) mod getbinaries;
pub(crate) mod list;
mod login;
mod logout;
pub(crate) mod maintainer;
pub(crate) mod meta;
pub(crate) mod rdelete;
pub(crate) mod rebuild;
pub(crate) mod remove;
pub(crate) mod results;
pub(crate) mod scc_policy;
pub(crate) mod search;
pub(crate) mod service;
pub(crate) mod signkey;
pub(crate) mod status;
pub(crate) mod token;
pub(crate) mod update;
pub(crate) mod whois;
pub(crate) mod yocto;

use anyhow::Result;

use crate::cli::{Cli, Command};
use crate::context::Context;

pub(crate) async fn run(cli: Cli, context: &Context) -> Result<()> {
    let verbose = context.general().verbose;
    let quiet = context.general().quiet;
    match cli.command {
        Command::Login { qr, force } => login::run(context, qr, force, cli.quiet).await,
        Command::Logout => logout::run(context).await,
        Command::Api(args) => api::run(context, args).await,
        Command::Add(args) => add::run(context, args).await,
        Command::Checkout(args) => checkout::run(context, args).await,
        Command::Commit(args) => commit::run(context, args).await,
        Command::Service(args) => service::run(context, args).await,
        Command::Update(args) => update::run(context, args).await,
        Command::Status(args) => status::run(context, args, verbose, quiet).await,
        Command::Remove(args) => remove::run(context, args).await,
        Command::Diff(args) => diff::run(context, args, false, cli.no_pager).await,
        Command::LinkDiff(args) => diff::run(context, args, true, cli.no_pager).await,
        Command::Rdiff(args) => collaboration::rdiff::run(context, args, cli.no_pager).await,
        Command::Copypac(args) => collaboration::copy::run(context, args).await,
        Command::Linkpac(args) => collaboration::descriptors::link(context, args).await,
        Command::Branch(args) => collaboration::branch::run(context, args).await,
        Command::BranchCheckout(args) => {
            collaboration::branch::run(context, args.with_checkout()).await
        }
        Command::Aggregatepac(args) => collaboration::descriptors::aggregate(context, args).await,
        Command::List(args) => list::run(context, args, list::Alias::List).await,
        Command::LongList(args) => list::run(context, args, list::Alias::Ll).await,
        Command::ExpandedList(args) => list::run(context, args, list::Alias::ExpandedLong).await,
        Command::Cat(args) => cat::run(context, args, cat::Mode::Cat, cli.no_pager).await,
        Command::Less(args) => cat::run(context, args, cat::Mode::Less, cli.no_pager).await,
        Command::Blame(args) => cat::run(context, args, cat::Mode::Blame, cli.no_pager).await,
        Command::Meta(args) => meta::run(context, args).await,
        Command::Flag(args) => flag::run(context, args).await,
        Command::Yocto(args) => yocto::run(context, args).await,
        Command::SccPolicy(args) => scc_policy::run(context, args).await,
        Command::Search(args) => search::run(context, args, false).await,
        Command::Bse(args) => search::run(context, args, true).await,
        Command::Token(args) => token::run(context, args).await,
        Command::Results(args) => results::run(context, args, verbose, false).await,
        Command::ProjectResults(args) => results::run(context, args, verbose, true).await,
        Command::Buildlog(args) => buildlog::run(context, args, false).await,
        Command::BuildlogTail(args) => buildlog::run(context, args, true).await,
        Command::Rebuild(args) => rebuild::run(context, args).await,
        Command::Build(args) => build::run(context, args, false).await,
        Command::Chroot(args) => build::run(context, args, true).await,
        Command::Buildinfo(args) => buildinfo::run(context, args).await,
        Command::Buildconfig(args) => buildconfig::run(context, args).await,
        Command::Getbinaries(args) => getbinaries::run(context, args).await,
        Command::Signkey(args) => signkey::run(context, args).await,
        Command::Maintainer(args) => maintainer::run(context, args).await,
        Command::Rdelete(args) => rdelete::run(context, args, false).await,
        Command::Deleteprj(args) => rdelete::run(context, args, true).await,
        Command::Whois(args) => whois::run(context, args).await,
    }
}
